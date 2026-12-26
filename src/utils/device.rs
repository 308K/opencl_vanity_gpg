use ocl::core::{DeviceInfo as OclInfo, DeviceInfoResult};
use ocl::{Device, Platform};
use std::sync::Mutex;

pub struct DeviceInfo {
    pub name: String,
    pub platform_name: String,
    pub max_work_group_size: usize,
    pub max_work_item_sizes: Vec<usize>,
    pub max_work_item_dimensions: u32,

    // hold the actual device
    pub platform: Platform,
    pub device: Device,
}

pub struct DeviceList(pub Vec<DeviceInfo>);

impl DeviceInfo {
    pub fn new(device: Device, platform: Platform) -> anyhow::Result<Self> {
        Ok(Self {
            platform,
            name: device.name()?,
            platform_name: platform.name()?,
            max_work_group_size: match device.info(OclInfo::MaxWorkGroupSize)? {
                DeviceInfoResult::MaxWorkGroupSize(size) => size,
                _ => unreachable!(),
            },
            max_work_item_sizes: match device.info(OclInfo::MaxWorkItemSizes)? {
                DeviceInfoResult::MaxWorkItemSizes(wgs) => wgs,
                _ => unreachable!(),
            },
            max_work_item_dimensions: match device.info(OclInfo::MaxWorkItemDimensions)? {
                DeviceInfoResult::MaxWorkItemDimensions(dim) => dim,
                _ => unreachable!(),
            },
            device,
        })
    }
}

impl DeviceList {
    pub fn new() -> anyhow::Result<Self> {
        // PoCL 6.0 can return an empty list while another thread initializes its devices.
        // Serialize discovery only, keeping subsequent queries fresh and jobs independent.
        static DISCOVERY: Mutex<()> = Mutex::new(());
        let _guard = DISCOVERY.lock().unwrap_or_else(|err| err.into_inner());

        let platforms = Platform::list_from_core(ocl::core::get_platform_ids()?);
        let mut list = Vec::with_capacity(platforms.len());
        for platform in platforms {
            if let Ok(devices) = Device::list_all(platform) {
                for device in devices {
                    list.push(DeviceInfo::new(device, platform)?);
                }
            }
        }
        Ok(Self(list))
    }
}

impl std::fmt::Debug for DeviceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{} ({}, MaxWorkGroupSize={}, MaxWorkItemSizes={}, MaxWorkItemDimensions={})",
            self.name,
            self.platform_name,
            self.max_work_group_size,
            self.max_work_item_sizes
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<String>>()
                .join(", "),
            self.max_work_item_dimensions
        )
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
                let devices = DeviceList::new().unwrap();
                assert!(!devices.is_empty(), "OpenCL discovery returned no devices");
            });
        }
    });
}
