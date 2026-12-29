use crate::cuda::{self, CudaDeviceInfo};
use crate::utils::Backend;
use log::debug;
use ocl::core::{DeviceInfo as OclInfo, DeviceInfoResult};
use ocl::{Device, Platform};
use std::sync::Mutex;

pub enum DeviceBackend {
    Cuda(CudaDeviceInfo),
    OpenCl {
        platform: Platform,
        device: Device,
        max_work_group_size: usize,
        max_work_item_sizes: Vec<usize>,
        max_work_item_dimensions: u32,
    },
}

pub struct DeviceInfo {
    pub name: String,
    pub platform_name: String,
    pub backend: DeviceBackend,
}

pub struct DeviceList(pub Vec<DeviceInfo>);

impl DeviceInfo {
    pub fn from_opencl(device: Device, platform: Platform) -> anyhow::Result<Self> {
        let max_work_group_size = match device.info(OclInfo::MaxWorkGroupSize)? {
            DeviceInfoResult::MaxWorkGroupSize(size) => size,
            _ => unreachable!(),
        };
        let max_work_item_sizes = match device.info(OclInfo::MaxWorkItemSizes)? {
            DeviceInfoResult::MaxWorkItemSizes(wgs) => wgs,
            _ => unreachable!(),
        };
        let max_work_item_dimensions = match device.info(OclInfo::MaxWorkItemDimensions)? {
            DeviceInfoResult::MaxWorkItemDimensions(dim) => dim,
            _ => unreachable!(),
        };
        Ok(Self {
            name: device.name()?,
            platform_name: platform.name()?,
            backend: DeviceBackend::OpenCl {
                platform,
                device,
                max_work_group_size,
                max_work_item_sizes,
                max_work_item_dimensions,
            },
        })
    }

    pub fn from_cuda(info: CudaDeviceInfo) -> Self {
        let platform_name = format!(
            "CUDA SM {}.{}",
            info.compute_major, info.compute_minor
        );
        Self {
            name: info.name.clone(),
            platform_name,
            backend: DeviceBackend::Cuda(info),
        }
    }

    pub fn is_cuda(&self) -> bool {
        matches!(self.backend, DeviceBackend::Cuda(_))
    }

    pub fn backend_label(&self) -> &'static str {
        match self.backend {
            DeviceBackend::Cuda(_) => "CUDA",
            DeviceBackend::OpenCl { .. } => "OpenCL",
        }
    }

    pub fn opencl_platform(&self) -> Option<Platform> {
        match self.backend {
            DeviceBackend::OpenCl { platform, .. } => Some(platform),
            DeviceBackend::Cuda(_) => None,
        }
    }

    pub fn default_dimension(&self) -> usize {
        match &self.backend {
            DeviceBackend::Cuda(_) => 1_048_576,
            DeviceBackend::OpenCl {
                max_work_item_sizes,
                ..
            } => max_work_item_sizes
                .iter()
                .take(2)
                .product::<usize>()
                .max(1_048_576),
        }
    }
}

fn discover_opencl() -> anyhow::Result<Vec<DeviceInfo>> {
    // PoCL 6.0 can return an empty list while another thread initializes its devices.
    // Serialize discovery only, keeping subsequent queries fresh and jobs independent.
    static DISCOVERY: Mutex<()> = Mutex::new(());
    let _guard = DISCOVERY.lock().unwrap_or_else(|err| err.into_inner());

    let platforms = Platform::list_from_core(ocl::core::get_platform_ids()?);
    let mut list = Vec::with_capacity(platforms.len());
    for platform in platforms {
        if let Ok(devices) = Device::list_all(platform) {
            for device in devices {
                list.push(DeviceInfo::from_opencl(device, platform)?);
            }
        }
    }
    Ok(list)
}

impl DeviceList {
    pub fn new() -> anyhow::Result<Self> {
        Self::for_backend(Backend::Auto)
    }

    pub fn for_backend(backend: Backend) -> anyhow::Result<Self> {
        match backend {
            Backend::Cuda => {
                let devices = cuda::list_devices()?
                    .into_iter()
                    .map(DeviceInfo::from_cuda)
                    .collect();
                Ok(Self(devices))
            }
            Backend::Opencl => Ok(Self(discover_opencl()?)),
            Backend::Auto => {
                let mut list = Vec::new();
                match cuda::list_devices() {
                    Ok(cuda_devs) => {
                        list.extend(cuda_devs.into_iter().map(DeviceInfo::from_cuda));
                    }
                    Err(err) => {
                        debug!("CUDA backend unavailable, falling back to OpenCL: {err:#}");
                    }
                }
                match discover_opencl() {
                    Ok(ocl_devs) => list.extend(ocl_devs),
                    Err(err) if !list.is_empty() => {
                        debug!("OpenCL discovery failed while CUDA devices are available: {err:#}");
                    }
                    Err(err) => return Err(err),
                }
                Ok(Self(list))
            }
        }
    }
}

impl std::fmt::Debug for DeviceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self.backend {
            DeviceBackend::Cuda(info) => write!(
                f,
                "[CUDA] {} (SM {}.{}, {} SMs, MaxThreadsPerBlock={})",
                self.name,
                info.compute_major,
                info.compute_minor,
                info.multiprocessor_count,
                info.max_threads_per_block
            ),
            DeviceBackend::OpenCl {
                max_work_group_size,
                max_work_item_sizes,
                max_work_item_dimensions,
                ..
            } => write!(
                f,
                "[OpenCL] {} ({}, MaxWorkGroupSize={}, MaxWorkItemSizes={}, MaxWorkItemDimensions={})",
                self.name,
                self.platform_name,
                max_work_group_size,
                max_work_item_sizes
                    .iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<String>>()
                    .join(", "),
                max_work_item_dimensions
            ),
        }
    }
}

impl std::ops::Deref for DeviceList {
    type Target = Vec<DeviceInfo>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn concurrent_discovery_finds_devices_on_every_thread() {
    const THREADS: usize = 4;
    let start = std::sync::Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                start.wait();
                let devices = DeviceList::for_backend(Backend::Opencl).unwrap();
                assert!(!devices.is_empty(), "OpenCL discovery returned no devices");
            });
        }
    });
}
