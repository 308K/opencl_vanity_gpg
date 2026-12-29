#![allow(non_camel_case_types, non_snake_case)]

use anyhow::{anyhow, bail, ensure, Context, Result};
use libloading::Library;
use log::{debug, info};
use std::{
    ffi::{c_char, c_int, c_uint, c_void, CStr, CString},
    path::{Path, PathBuf},
    ptr,
    sync::OnceLock,
};

pub const SLOTS: usize = 2;
pub const BLOCK_SIZE: u32 = 256;
/// Up to 12 SHA-1 chunks (16 + 11 * 80 = 896 u32 = 3584 bytes) fit comfortably
/// inside CUDA's 4096-byte kernel parameter constant bank `c[0x0]`.
/// Covers every supported cipher suite (Ed25519=1, Cv25519/P256=2, P384/P521=3, RSA4096=9).
pub const MAX_PARAM_CHUNKS: usize = 12;

type CUresult = c_int;
type CUdevice = c_int;
type CUdeviceptr = u64;
type CUcontext = *mut c_void;
type CUmodule = *mut c_void;
type CUfunction = *mut c_void;
type CUstream = *mut c_void;
type CUevent = *mut c_void;
type nvrtcResult = c_int;
type nvrtcProgram = *mut c_void;

const CUDA_SUCCESS: CUresult = 0;
const NVRTC_SUCCESS: nvrtcResult = 0;

// CUdevice_attribute values
const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK: c_int = 1;
const CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_X: c_int = 5;
const CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT: c_int = 16;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: c_int = 75;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: c_int = 76;

// Context / stream / event / pinned host flags
const CU_CTX_SCHED_BLOCKING_SYNC: c_uint = 0x04;
const CU_STREAM_NON_BLOCKING: c_uint = 0x01;
const CU_EVENT_DISABLE_TIMING: c_uint = 0x02;
const CU_MEMHOSTALLOC_PORTABLE: c_uint = 0x01;

struct CudaDriver {
    _lib: Library,
    cuInit: unsafe extern "C" fn(c_uint) -> CUresult,
    cuDeviceGetCount: unsafe extern "C" fn(*mut c_int) -> CUresult,
    cuDeviceGet: unsafe extern "C" fn(*mut CUdevice, c_int) -> CUresult,
    cuDeviceGetName: unsafe extern "C" fn(*mut c_char, c_int, CUdevice) -> CUresult,
    cuDeviceGetAttribute: unsafe extern "C" fn(*mut c_int, c_int, CUdevice) -> CUresult,
    cuCtxCreate_v2: unsafe extern "C" fn(*mut CUcontext, c_uint, CUdevice) -> CUresult,
    cuCtxDestroy_v2: unsafe extern "C" fn(CUcontext) -> CUresult,
    cuCtxSetCurrent: unsafe extern "C" fn(CUcontext) -> CUresult,
    cuModuleLoadData: unsafe extern "C" fn(*mut CUmodule, *const c_void) -> CUresult,
    cuModuleUnload: unsafe extern "C" fn(CUmodule) -> CUresult,
    cuModuleGetFunction: unsafe extern "C" fn(*mut CUfunction, CUmodule, *const c_char) -> CUresult,
    cuMemAlloc_v2: unsafe extern "C" fn(*mut CUdeviceptr, usize) -> CUresult,
    cuMemFree_v2: unsafe extern "C" fn(CUdeviceptr) -> CUresult,
    cuMemHostAlloc: unsafe extern "C" fn(*mut *mut c_void, usize, c_uint) -> CUresult,
    cuMemFreeHost: unsafe extern "C" fn(*mut c_void) -> CUresult,
    cuMemcpyHtoDAsync_v2:
        unsafe extern "C" fn(CUdeviceptr, *const c_void, usize, CUstream) -> CUresult,
    cuMemcpyDtoHAsync_v2:
        unsafe extern "C" fn(*mut c_void, CUdeviceptr, usize, CUstream) -> CUresult,
    cuMemsetD32Async: unsafe extern "C" fn(CUdeviceptr, c_uint, usize, CUstream) -> CUresult,
    cuStreamCreate: unsafe extern "C" fn(*mut CUstream, c_uint) -> CUresult,
    cuStreamDestroy_v2: unsafe extern "C" fn(CUstream) -> CUresult,
    cuStreamSynchronize: unsafe extern "C" fn(CUstream) -> CUresult,
    cuEventCreate: unsafe extern "C" fn(*mut CUevent, c_uint) -> CUresult,
    cuEventDestroy_v2: unsafe extern "C" fn(CUevent) -> CUresult,
    cuEventRecord: unsafe extern "C" fn(CUevent, CUstream) -> CUresult,
    cuEventSynchronize: unsafe extern "C" fn(CUevent) -> CUresult,
    cuLaunchKernel: unsafe extern "C" fn(
        CUfunction,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        CUstream,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> CUresult,
    cuGetErrorName: Option<unsafe extern "C" fn(CUresult, *mut *const c_char) -> CUresult>,
    cuGetErrorString: Option<unsafe extern "C" fn(CUresult, *mut *const c_char) -> CUresult>,
}

// SAFETY: CUDA Driver API function pointers are process-wide thread-safe entry points.
unsafe impl Send for CudaDriver {}
unsafe impl Sync for CudaDriver {}

impl CudaDriver {
    fn load() -> Result<Self> {
        #[cfg(target_os = "windows")]
        let candidates = ["nvcuda.dll"];
        #[cfg(target_os = "linux")]
        let candidates = ["libcuda.so.1", "libcuda.so"];
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        let candidates: [&str; 0] = [];

        let mut last_err = String::from("当前平台不支持 CUDA");
        let mut loaded = None;
        for name in candidates {
            match unsafe { Library::new(name) } {
                Ok(lib) => {
                    loaded = Some(lib);
                    break;
                }
                Err(e) => last_err = format!("{name}: {e}"),
            }
        }
        let lib = loaded.ok_or_else(|| anyhow!("无法加载 CUDA 驱动 ({last_err})"))?;

        macro_rules! sym {
            ($name:ident, $ty:ty) => {
                *unsafe { lib.get::<$ty>(concat!(stringify!($name), "\0").as_bytes()) }
                    .with_context(|| format!("CUDA 驱动缺少符号 {}", stringify!($name)))?
            };
        }

        let driver = Self {
            cuInit: sym!(cuInit, unsafe extern "C" fn(c_uint) -> CUresult),
            cuDeviceGetCount: sym!(cuDeviceGetCount, unsafe extern "C" fn(*mut c_int) -> CUresult),
            cuDeviceGet: sym!(cuDeviceGet, unsafe extern "C" fn(*mut CUdevice, c_int) -> CUresult),
            cuDeviceGetName: sym!(
                cuDeviceGetName,
                unsafe extern "C" fn(*mut c_char, c_int, CUdevice) -> CUresult
            ),
            cuDeviceGetAttribute: sym!(
                cuDeviceGetAttribute,
                unsafe extern "C" fn(*mut c_int, c_int, CUdevice) -> CUresult
            ),
            cuCtxCreate_v2: sym!(
                cuCtxCreate_v2,
                unsafe extern "C" fn(*mut CUcontext, c_uint, CUdevice) -> CUresult
            ),
            cuCtxDestroy_v2: sym!(cuCtxDestroy_v2, unsafe extern "C" fn(CUcontext) -> CUresult),
            cuCtxSetCurrent: sym!(cuCtxSetCurrent, unsafe extern "C" fn(CUcontext) -> CUresult),
            cuModuleLoadData: sym!(
                cuModuleLoadData,
                unsafe extern "C" fn(*mut CUmodule, *const c_void) -> CUresult
            ),
            cuModuleUnload: sym!(cuModuleUnload, unsafe extern "C" fn(CUmodule) -> CUresult),
            cuModuleGetFunction: sym!(
                cuModuleGetFunction,
                unsafe extern "C" fn(*mut CUfunction, CUmodule, *const c_char) -> CUresult
            ),
            cuMemAlloc_v2: sym!(
                cuMemAlloc_v2,
                unsafe extern "C" fn(*mut CUdeviceptr, usize) -> CUresult
            ),
            cuMemFree_v2: sym!(cuMemFree_v2, unsafe extern "C" fn(CUdeviceptr) -> CUresult),
            cuMemHostAlloc: sym!(
                cuMemHostAlloc,
                unsafe extern "C" fn(*mut *mut c_void, usize, c_uint) -> CUresult
            ),
            cuMemFreeHost: sym!(cuMemFreeHost, unsafe extern "C" fn(*mut c_void) -> CUresult),
            cuMemcpyHtoDAsync_v2: sym!(
                cuMemcpyHtoDAsync_v2,
                unsafe extern "C" fn(CUdeviceptr, *const c_void, usize, CUstream) -> CUresult
            ),
            cuMemcpyDtoHAsync_v2: sym!(
                cuMemcpyDtoHAsync_v2,
                unsafe extern "C" fn(*mut c_void, CUdeviceptr, usize, CUstream) -> CUresult
            ),
            cuMemsetD32Async: sym!(
                cuMemsetD32Async,
                unsafe extern "C" fn(CUdeviceptr, c_uint, usize, CUstream) -> CUresult
            ),
            cuStreamCreate: sym!(
                cuStreamCreate,
                unsafe extern "C" fn(*mut CUstream, c_uint) -> CUresult
            ),
            cuStreamDestroy_v2: sym!(
                cuStreamDestroy_v2,
                unsafe extern "C" fn(CUstream) -> CUresult
            ),
            cuStreamSynchronize: sym!(
                cuStreamSynchronize,
                unsafe extern "C" fn(CUstream) -> CUresult
            ),
            cuEventCreate: sym!(
                cuEventCreate,
                unsafe extern "C" fn(*mut CUevent, c_uint) -> CUresult
            ),
            cuEventDestroy_v2: sym!(cuEventDestroy_v2, unsafe extern "C" fn(CUevent) -> CUresult),
            cuEventRecord: sym!(
                cuEventRecord,
                unsafe extern "C" fn(CUevent, CUstream) -> CUresult
            ),
            cuEventSynchronize: sym!(cuEventSynchronize, unsafe extern "C" fn(CUevent) -> CUresult),
            cuLaunchKernel: sym!(
                cuLaunchKernel,
                unsafe extern "C" fn(
                    CUfunction,
                    c_uint,
                    c_uint,
                    c_uint,
                    c_uint,
                    c_uint,
                    c_uint,
                    c_uint,
                    CUstream,
                    *mut *mut c_void,
                    *mut *mut c_void,
                ) -> CUresult
            ),
            cuGetErrorName: unsafe { lib.get(b"cuGetErrorName\0") }.ok().map(|s| *s),
            cuGetErrorString: unsafe { lib.get(b"cuGetErrorString\0") }.ok().map(|s| *s),
            _lib: lib,
        };

        driver.check(unsafe { (driver.cuInit)(0) }, "cuInit")?;
        Ok(driver)
    }

    fn error_message(&self, code: CUresult) -> String {
        let mut name_ptr: *const c_char = ptr::null();
        let mut desc_ptr: *const c_char = ptr::null();
        let name = self
            .cuGetErrorName
            .and_then(|f| {
                (unsafe { f(code, &mut name_ptr) } == CUDA_SUCCESS && !name_ptr.is_null())
                    .then(|| unsafe { CStr::from_ptr(name_ptr).to_string_lossy().into_owned() })
            })
            .unwrap_or_else(|| format!("CUDA_ERROR_{code}"));
        let desc = self.cuGetErrorString.and_then(|f| {
            (unsafe { f(code, &mut desc_ptr) } == CUDA_SUCCESS && !desc_ptr.is_null())
                .then(|| unsafe { CStr::from_ptr(desc_ptr).to_string_lossy().into_owned() })
        });
        match desc {
            Some(d) => format!("{name}: {d}"),
            None => name,
        }
    }

    fn check(&self, code: CUresult, op: &str) -> Result<()> {
        if code == CUDA_SUCCESS {
            Ok(())
        } else {
            bail!("CUDA {op} 失败: {}", self.error_message(code))
        }
    }
}

struct Nvrtc {
    _lib: Library,
    nvrtcCreateProgram: unsafe extern "C" fn(
        *mut nvrtcProgram,
        *const c_char,
        *const c_char,
        c_int,
        *const *const c_char,
        *const *const c_char,
    ) -> nvrtcResult,
    nvrtcCompileProgram:
        unsafe extern "C" fn(nvrtcProgram, c_int, *const *const c_char) -> nvrtcResult,
    nvrtcGetProgramLogSize: unsafe extern "C" fn(nvrtcProgram, *mut usize) -> nvrtcResult,
    nvrtcGetProgramLog: unsafe extern "C" fn(nvrtcProgram, *mut c_char) -> nvrtcResult,
    nvrtcGetPTXSize: unsafe extern "C" fn(nvrtcProgram, *mut usize) -> nvrtcResult,
    nvrtcGetPTX: unsafe extern "C" fn(nvrtcProgram, *mut c_char) -> nvrtcResult,
    nvrtcGetCUBINSize: Option<unsafe extern "C" fn(nvrtcProgram, *mut usize) -> nvrtcResult>,
    nvrtcGetCUBIN: Option<unsafe extern "C" fn(nvrtcProgram, *mut c_char) -> nvrtcResult>,
    nvrtcDestroyProgram: unsafe extern "C" fn(*mut nvrtcProgram) -> nvrtcResult,
    nvrtcGetErrorString: Option<unsafe extern "C" fn(nvrtcResult) -> *const c_char>,
    supported_archs: Vec<i32>,
}

unsafe impl Send for Nvrtc {}
unsafe impl Sync for Nvrtc {}

#[cfg(target_os = "windows")]
fn load_library_path(path: &Path) -> std::result::Result<Library, libloading::Error> {
    use libloading::os::windows::{Library as WinLibrary, LOAD_WITH_ALTERED_SEARCH_PATH};
    // Ensure nvrtc64_*.dll resolves its sibling nvrtc-builtins64_*.dll from the same directory.
    unsafe { WinLibrary::load_with_flags(path, LOAD_WITH_ALTERED_SEARCH_PATH) }.map(Library::from)
}

#[cfg(not(target_os = "windows"))]
fn load_library_path(path: &Path) -> std::result::Result<Library, libloading::Error> {
    unsafe { Library::new(path) }
}

fn find_nvrtc_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    #[cfg(target_os = "windows")]
    {
        // Search CUDA_PATH / CUDA_HOME first, then standard toolkit install directories, then PATH.
        let mut dirs = Vec::new();
        for var in ["CUDA_PATH", "CUDA_HOME"] {
            if let Ok(base) = std::env::var(var) {
                let base = PathBuf::from(base);
                dirs.push(base.join("bin").join("x64"));
                dirs.push(base.join("bin"));
            }
        }
        let default_root = PathBuf::from(r"C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA");
        if let Ok(entries) = std::fs::read_dir(&default_root) {
            let mut versions: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            // Prefer newer CUDA versions first.
            versions.sort();
            versions.reverse();
            for v in versions {
                dirs.push(v.join("bin").join("x64"));
                dirs.push(v.join("bin"));
            }
        }
        for dir in dirs {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                let mut dlls: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| {
                                let lower = n.to_ascii_lowercase();
                                lower.starts_with("nvrtc64_")
                                    && lower.ends_with(".dll")
                                    && !lower.contains("builtins")
                            })
                    })
                    .collect();
                dlls.sort();
                dlls.reverse();
                paths.extend(dlls);
            }
        }
        for name in [
            "nvrtc64_130_0.dll",
            "nvrtc64_120_0.dll",
            "nvrtc64_112_0.dll",
            "nvrtc64_111_0.dll",
            "nvrtc64_110_0.dll",
        ] {
            paths.push(PathBuf::from(name));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let names = [
            "libnvrtc.so.13",
            "libnvrtc.so.12",
            "libnvrtc.so.11.2",
            "libnvrtc.so",
        ];
        for name in names {
            paths.push(PathBuf::from(name));
        }
        for var in ["CUDA_PATH", "CUDA_HOME"] {
            if let Ok(base) = std::env::var(var) {
                let lib64 = PathBuf::from(base).join("lib64");
                for name in names {
                    paths.push(lib64.join(name));
                }
            }
        }
        for dir in ["/usr/local/cuda/lib64", "/usr/lib/x86_64-linux-gnu"] {
            let dir = Path::new(dir);
            for name in names {
                paths.push(dir.join(name));
            }
        }
    }

    paths
}

impl Nvrtc {
    fn load() -> Result<Self> {
        let mut last_err = String::from("未找到 NVRTC 运行时编译库（需要安装 CUDA Toolkit）");
        let mut loaded = None;
        for candidate in find_nvrtc_candidates() {
            let res = if candidate.is_absolute() {
                if !candidate.is_file() {
                    continue;
                }
                load_library_path(&candidate)
            } else {
                unsafe { Library::new(&candidate) }
            };
            match res {
                Ok(lib) => {
                    debug!("Loaded NVRTC from {}", candidate.display());
                    loaded = Some(lib);
                    break;
                }
                Err(e) => last_err = format!("{}: {e}", candidate.display()),
            }
        }
        let lib = loaded.ok_or_else(|| {
            anyhow!("无法加载 NVRTC ({last_err})，请确认已安装 CUDA Toolkit 并将其 bin/lib64 加入 PATH")
        })?;

        macro_rules! sym {
            ($name:ident, $ty:ty) => {
                *unsafe { lib.get::<$ty>(concat!(stringify!($name), "\0").as_bytes()) }
                    .with_context(|| format!("NVRTC 缺少符号 {}", stringify!($name)))?
            };
        }

        let get_num_archs = unsafe {
            lib.get::<unsafe extern "C" fn(*mut c_int) -> nvrtcResult>(
                b"nvrtcGetNumSupportedArchs\0",
            )
        }
        .ok()
        .map(|s| *s);
        let get_archs = unsafe {
            lib.get::<unsafe extern "C" fn(*mut c_int) -> nvrtcResult>(b"nvrtcGetSupportedArchs\0")
        }
        .ok()
        .map(|s| *s);

        let mut supported_archs = Vec::new();
        if let (Some(f_num), Some(f_archs)) = (get_num_archs, get_archs) {
            let mut n = 0;
            if unsafe { f_num(&mut n) } == NVRTC_SUCCESS && n > 0 {
                supported_archs.resize(n as usize, 0);
                if unsafe { f_archs(supported_archs.as_mut_ptr()) } != NVRTC_SUCCESS {
                    supported_archs.clear();
                } else {
                    supported_archs.sort_unstable();
                }
            }
        }

        Ok(Self {
            nvrtcCreateProgram: sym!(
                nvrtcCreateProgram,
                unsafe extern "C" fn(
                    *mut nvrtcProgram,
                    *const c_char,
                    *const c_char,
                    c_int,
                    *const *const c_char,
                    *const *const c_char,
                ) -> nvrtcResult
            ),
            nvrtcCompileProgram: sym!(
                nvrtcCompileProgram,
                unsafe extern "C" fn(nvrtcProgram, c_int, *const *const c_char) -> nvrtcResult
            ),
            nvrtcGetProgramLogSize: sym!(
                nvrtcGetProgramLogSize,
                unsafe extern "C" fn(nvrtcProgram, *mut usize) -> nvrtcResult
            ),
            nvrtcGetProgramLog: sym!(
                nvrtcGetProgramLog,
                unsafe extern "C" fn(nvrtcProgram, *mut c_char) -> nvrtcResult
            ),
            nvrtcGetPTXSize: sym!(
                nvrtcGetPTXSize,
                unsafe extern "C" fn(nvrtcProgram, *mut usize) -> nvrtcResult
            ),
            nvrtcGetPTX: sym!(
                nvrtcGetPTX,
                unsafe extern "C" fn(nvrtcProgram, *mut c_char) -> nvrtcResult
            ),
            nvrtcGetCUBINSize: unsafe { lib.get(b"nvrtcGetCUBINSize\0") }.ok().map(|s| *s),
            nvrtcGetCUBIN: unsafe { lib.get(b"nvrtcGetCUBIN\0") }.ok().map(|s| *s),
            nvrtcDestroyProgram: sym!(
                nvrtcDestroyProgram,
                unsafe extern "C" fn(*mut nvrtcProgram) -> nvrtcResult
            ),
            nvrtcGetErrorString: unsafe { lib.get(b"nvrtcGetErrorString\0") }
                .ok()
                .map(|s| *s),
            supported_archs,
            _lib: lib,
        })
    }

    fn error_string(&self, code: nvrtcResult) -> String {
        self.nvrtcGetErrorString
            .map(|f| unsafe {
                let p = f(code);
                if p.is_null() {
                    format!("NVRTC_ERROR_{code}")
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            })
            .unwrap_or_else(|| format!("NVRTC_ERROR_{code}"))
    }

    /// Choose `(arch_flag, emit_cubin)` for a device with compute capability `(major, minor)`.
    /// Returns `None` if this NVRTC build dropped support for the device's architecture.
    fn select_target(&self, major: i32, minor: i32) -> Option<(String, bool)> {
        let cc = major * 10 + minor;
        let can_cubin = self.nvrtcGetCUBINSize.is_some() && self.nvrtcGetCUBIN.is_some();
        if self.supported_archs.is_empty() {
            return Some((format!("-arch=compute_{cc}"), false));
        }
        if can_cubin && self.supported_archs.binary_search(&cc).is_ok() {
            return Some((format!("-arch=sm_{cc}"), true));
        }
        let highest = self
            .supported_archs
            .iter()
            .copied()
            .filter(|&a| a <= cc)
            .max()?;
        Some((format!("-arch=compute_{highest}"), false))
    }

    fn compile(&self, source: &str, major: i32, minor: i32) -> Result<Vec<u8>> {
        let (arch_opt, emit_cubin) = self.select_target(major, minor).ok_or_else(|| {
            anyhow!("当前 NVRTC 版本不支持该 GPU 的计算能力 SM {major}.{minor}")
        })?;
        let c_src = CString::new(source).context("CUDA 内核源码包含非法空字节")?;
        let c_name = CString::new("shader.cu").unwrap();
        let c_arch = CString::new(arch_opt.as_str()).unwrap();

        let mut prog: nvrtcProgram = ptr::null_mut();
        let res = unsafe {
            (self.nvrtcCreateProgram)(
                &mut prog,
                c_src.as_ptr(),
                c_name.as_ptr(),
                0,
                ptr::null(),
                ptr::null(),
            )
        };
        ensure!(
            res == NVRTC_SUCCESS,
            "nvrtcCreateProgram 失败: {}",
            self.error_string(res)
        );

        struct ProgGuard<'a>(&'a Nvrtc, nvrtcProgram);
        impl Drop for ProgGuard<'_> {
            fn drop(&mut self) {
                unsafe {
                    (self.0.nvrtcDestroyProgram)(&mut self.1);
                }
            }
        }
        let _guard = ProgGuard(self, prog);

        let opts = [c_arch.as_ptr()];
        let compile_res = unsafe { (self.nvrtcCompileProgram)(prog, opts.len() as c_int, opts.as_ptr()) };

        let mut log_size = 0usize;
        if unsafe { (self.nvrtcGetProgramLogSize)(prog, &mut log_size) } == NVRTC_SUCCESS
            && log_size > 1
        {
            let mut log_buf = vec![0u8; log_size];
            if unsafe { (self.nvrtcGetProgramLog)(prog, log_buf.as_mut_ptr() as *mut c_char) }
                == NVRTC_SUCCESS
            {
                let log_str = String::from_utf8_lossy(&log_buf)
                    .trim_end_matches('\0')
                    .trim()
                    .to_owned();
                if compile_res != NVRTC_SUCCESS {
                    bail!(
                        "CUDA 内核编译失败 ({}):\n{}",
                        self.error_string(compile_res),
                        log_str
                    );
                } else if !log_str.is_empty() {
                    debug!("NVRTC build log:\n{log_str}");
                }
            }
        }
        ensure!(
            compile_res == NVRTC_SUCCESS,
            "CUDA 内核编译失败: {}",
            self.error_string(compile_res)
        );

        if emit_cubin {
            let get_size = self.nvrtcGetCUBINSize.unwrap();
            let get_data = self.nvrtcGetCUBIN.unwrap();
            let mut size = 0usize;
            let r = unsafe { get_size(prog, &mut size) };
            ensure!(
                r == NVRTC_SUCCESS && size > 0,
                "nvrtcGetCUBINSize 失败: {}",
                self.error_string(r)
            );
            let mut cubin = vec![0u8; size];
            let r = unsafe { get_data(prog, cubin.as_mut_ptr() as *mut c_char) };
            ensure!(
                r == NVRTC_SUCCESS,
                "nvrtcGetCUBIN 失败: {}",
                self.error_string(r)
            );
            Ok(cubin)
        } else {
            let mut size = 0usize;
            let r = unsafe { (self.nvrtcGetPTXSize)(prog, &mut size) };
            ensure!(
                r == NVRTC_SUCCESS && size > 0,
                "nvrtcGetPTXSize 失败: {}",
                self.error_string(r)
            );
            let mut ptx = vec![0u8; size];
            let r = unsafe { (self.nvrtcGetPTX)(prog, ptx.as_mut_ptr() as *mut c_char) };
            ensure!(
                r == NVRTC_SUCCESS,
                "nvrtcGetPTX 失败: {}",
                self.error_string(r)
            );
            if ptx.last() != Some(&0) {
                ptx.push(0);
            }
            Ok(ptx)
        }
    }
}

fn driver() -> Result<&'static CudaDriver> {
    static DRIVER: OnceLock<std::result::Result<CudaDriver, String>> = OnceLock::new();
    match DRIVER.get_or_init(|| CudaDriver::load().map_err(|e| format!("{e:#}"))) {
        Ok(d) => Ok(d),
        Err(msg) => Err(anyhow!("{msg}")),
    }
}

fn nvrtc() -> Result<&'static Nvrtc> {
    static NVRTC: OnceLock<std::result::Result<Nvrtc, String>> = OnceLock::new();
    match NVRTC.get_or_init(|| Nvrtc::load().map_err(|e| format!("{e:#}"))) {
        Ok(n) => Ok(n),
        Err(msg) => Err(anyhow!("{msg}")),
    }
}

#[derive(Clone, Debug)]
pub struct CudaDeviceInfo {
    pub ordinal: i32,
    pub name: String,
    pub compute_major: i32,
    pub compute_minor: i32,
    pub multiprocessor_count: i32,
    pub max_threads_per_block: usize,
    pub max_grid_dim_x: usize,
}

pub fn list_devices() -> Result<Vec<CudaDeviceInfo>> {
    let drv = driver()?;
    let rtc = nvrtc()?;

    let mut count: c_int = 0;
    drv.check(unsafe { (drv.cuDeviceGetCount)(&mut count) }, "cuDeviceGetCount")?;

    let mut devices = Vec::with_capacity(count.max(0) as usize);
    for ordinal in 0..count {
        let mut dev: CUdevice = 0;
        drv.check(
            unsafe { (drv.cuDeviceGet)(&mut dev, ordinal) },
            "cuDeviceGet",
        )?;

        let mut name_buf = [0u8; 256];
        drv.check(
            unsafe {
                (drv.cuDeviceGetName)(
                    name_buf.as_mut_ptr() as *mut c_char,
                    name_buf.len() as c_int,
                    dev,
                )
            },
            "cuDeviceGetName",
        )?;
        let name = unsafe { CStr::from_ptr(name_buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .trim()
            .to_owned();

        let attr = |a: c_int, label: &str| -> Result<i32> {
            let mut val: c_int = 0;
            drv.check(
                unsafe { (drv.cuDeviceGetAttribute)(&mut val, a, dev) },
                label,
            )?;
            Ok(val)
        };

        let compute_major = attr(
            CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
            "COMPUTE_CAPABILITY_MAJOR",
        )?;
        let compute_minor = attr(
            CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
            "COMPUTE_CAPABILITY_MINOR",
        )?;
        if rtc.select_target(compute_major, compute_minor).is_none() {
            debug!(
                "Skipping CUDA device #{ordinal} ({name}): SM {compute_major}.{compute_minor} unsupported by NVRTC"
            );
            continue;
        }

        let multiprocessor_count = attr(
            CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT,
            "MULTIPROCESSOR_COUNT",
        )?;
        let max_threads_per_block = attr(
            CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK,
            "MAX_THREADS_PER_BLOCK",
        )? as usize;
        let max_grid_dim_x = attr(CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_X, "MAX_GRID_DIM_X")? as usize;

        devices.push(CudaDeviceInfo {
            ordinal,
            name,
            compute_major,
            compute_minor,
            multiprocessor_count,
            max_threads_per_block,
            max_grid_dim_x,
        });
    }
    Ok(devices)
}

/// Precompute `W[t] + K[t]` for every constant SHA-1 chunk `1..chunks` (which do not depend on `ts`).
pub fn precompute_wk(hashdata: &[u32], chunks: usize) -> Vec<u32> {
    if chunks <= 1 {
        return Vec::new();
    }
    const K: [u32; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];
    let mut out = Vec::with_capacity((chunks - 1) * 80);
    for chunk in 1..chunks {
        let mut w = [0u32; 80];
        w[..16].copy_from_slice(&hashdata[chunk * 16..(chunk + 1) * 16]);
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        for (t, &wt) in w.iter().enumerate() {
            out.push(wt.wrapping_add(K[t / 20]));
        }
    }
    out
}

struct CudaSlot {
    d_result: CUdeviceptr,
    h_result: *mut [u32; 2],
    d_hashdata: CUdeviceptr,
    d_wk: CUdeviceptr,
    h_params: Vec<u32>,
    event: CUevent,
    in_flight: bool,
    last_hit: bool,
}

pub struct CudaRunner {
    drv: &'static CudaDriver,
    ctx: CUcontext,
    module: CUmodule,
    func: CUfunction,
    stream: CUstream,
    slots: Vec<CudaSlot>,
    chunks: usize,
    use_param_struct: bool,
    grid_dim: u32,
    block_dim: u32,
    total_threads: u32,
    ts_min: u32,
    ts_max: u32,
}

impl CudaRunner {
    pub fn new(
        device: &CudaDeviceInfo,
        defines: &str,
        chunks: usize,
        dimension: usize,
        ts_min: u32,
        ts_max: u32,
    ) -> Result<Self> {
        let drv = driver()?;
        let rtc = nvrtc()?;
        let use_param_struct = chunks <= MAX_PARAM_CHUNKS;

        let total_threads = u32::try_from(dimension).context("线程数超出 CUDA 32 位限制")?;
        let block_dim = BLOCK_SIZE.min(device.max_threads_per_block as u32).max(32);
        let grid_dim = total_threads.div_ceil(block_dim);
        ensure!(
            grid_dim as usize <= device.max_grid_dim_x,
            "线程数 {dimension} 超出 CUDA 网格上限 ({})",
            device.max_grid_dim_x * block_dim as usize
        );

        let extra_defs = format!(
            "{defines}\n#define BLOCK_SIZE ({block_dim})\n#define USE_PARAM_STRUCT ({})\n",
            u8::from(use_param_struct)
        );
        let src = include_str!("../shader.cu").replace("#define __INJECTS__", &extra_defs);
        let binary = rtc.compile(&src, device.compute_major, device.compute_minor)?;

        let mut cu_dev: CUdevice = 0;
        drv.check(
            unsafe { (drv.cuDeviceGet)(&mut cu_dev, device.ordinal) },
            "cuDeviceGet",
        )?;

        let mut ctx: CUcontext = ptr::null_mut();
        drv.check(
            unsafe { (drv.cuCtxCreate_v2)(&mut ctx, CU_CTX_SCHED_BLOCKING_SYNC, cu_dev) },
            "cuCtxCreate_v2",
        )?;

        let mut runner = Self {
            drv,
            ctx,
            module: ptr::null_mut(),
            func: ptr::null_mut(),
            stream: ptr::null_mut(),
            slots: Vec::with_capacity(SLOTS),
            chunks,
            use_param_struct,
            grid_dim,
            block_dim,
            total_threads,
            ts_min,
            ts_max,
        };

        drv.check(
            unsafe { (drv.cuModuleLoadData)(&mut runner.module, binary.as_ptr() as *const c_void) },
            "cuModuleLoadData",
        )?;

        let func_name = CString::new("vanity_sha1").unwrap();
        drv.check(
            unsafe { (drv.cuModuleGetFunction)(&mut runner.func, runner.module, func_name.as_ptr()) },
            "cuModuleGetFunction",
        )?;

        drv.check(
            unsafe { (drv.cuStreamCreate)(&mut runner.stream, CU_STREAM_NON_BLOCKING) },
            "cuStreamCreate",
        )?;

        let param_words = 16 + chunks.saturating_sub(1) * 80;
        for _ in 0..SLOTS {
            let mut d_result: CUdeviceptr = 0;
            drv.check(
                unsafe { (drv.cuMemAlloc_v2)(&mut d_result, 2 * std::mem::size_of::<u32>()) },
                "cuMemAlloc(result)",
            )?;
            let mut h_raw: *mut c_void = ptr::null_mut();
            drv.check(
                unsafe {
                    (drv.cuMemHostAlloc)(
                        &mut h_raw,
                        2 * std::mem::size_of::<u32>(),
                        CU_MEMHOSTALLOC_PORTABLE,
                    )
                },
                "cuMemHostAlloc(result)",
            )?;
            let h_result = h_raw as *mut [u32; 2];
            unsafe {
                ptr::write(h_result, [0, 0]);
            }

            let mut d_hashdata: CUdeviceptr = 0;
            let mut d_wk: CUdeviceptr = 0;
            if !use_param_struct {
                drv.check(
                    unsafe {
                        (drv.cuMemAlloc_v2)(&mut d_hashdata, 16 * std::mem::size_of::<u32>())
                    },
                    "cuMemAlloc(hashdata)",
                )?;
                let wk_words = chunks.saturating_sub(1) * 80;
                if wk_words > 0 {
                    drv.check(
                        unsafe {
                            (drv.cuMemAlloc_v2)(&mut d_wk, wk_words * std::mem::size_of::<u32>())
                        },
                        "cuMemAlloc(wk)",
                    )?;
                }
            }

            let mut event: CUevent = ptr::null_mut();
            drv.check(
                unsafe { (drv.cuEventCreate)(&mut event, CU_EVENT_DISABLE_TIMING) },
                "cuEventCreate",
            )?;

            // Zero device result buffer once up front.
            drv.check(
                unsafe { (drv.cuMemsetD32Async)(d_result, 0, 2, runner.stream) },
                "cuMemsetD32Async(init)",
            )?;

            runner.slots.push(CudaSlot {
                d_result,
                h_result,
                d_hashdata,
                d_wk,
                h_params: Vec::with_capacity(param_words),
                event,
                in_flight: false,
                last_hit: false,
            });
        }

        drv.check(
            unsafe { (drv.cuStreamSynchronize)(runner.stream) },
            "cuStreamSynchronize(init)",
        )?;
        info!(
            "CUDA kernel ready: SM {}.{} ({} SMs, grid={}, block={}, param_bank={})",
            device.compute_major,
            device.compute_minor,
            device.multiprocessor_count,
            grid_dim,
            block_dim,
            use_param_struct
        );
        Ok(runner)
    }

    pub fn enqueue(&mut self, slot_idx: usize, hashdata: &[u32]) -> Result<()> {
        debug_assert_eq!(hashdata.len(), self.chunks * 16);
        let slot = &mut self.slots[slot_idx];
        debug_assert!(!slot.in_flight, "reusing an in-flight CUDA slot");

        if slot.last_hit {
            self.drv.check(
                unsafe { (self.drv.cuMemsetD32Async)(slot.d_result, 0, 2, self.stream) },
                "cuMemsetD32Async(reset)",
            )?;
            slot.last_hit = false;
        }

        slot.h_params.clear();
        slot.h_params.extend_from_slice(&hashdata[..16]);
        if self.chunks > 1 {
            slot.h_params.extend(precompute_wk(hashdata, self.chunks));
        }

        let mut d_result = slot.d_result;
        let mut ts_min = self.ts_min;
        let mut ts_max = self.ts_max;
        let mut total_threads = self.total_threads;
        let mut one: u32 = 1;

        // Mark in-flight before any async host-pointer DMA so Drop drains on partial failure.
        slot.in_flight = true;

        if self.use_param_struct {
            let mut params: [*mut c_void; 6] = [
                slot.h_params.as_mut_ptr() as *mut c_void,
                &mut d_result as *mut CUdeviceptr as *mut c_void,
                &mut ts_min as *mut u32 as *mut c_void,
                &mut ts_max as *mut u32 as *mut c_void,
                &mut total_threads as *mut u32 as *mut c_void,
                &mut one as *mut u32 as *mut c_void,
            ];
            self.drv.check(
                unsafe {
                    (self.drv.cuLaunchKernel)(
                        self.func,
                        self.grid_dim,
                        1,
                        1,
                        self.block_dim,
                        1,
                        1,
                        0,
                        self.stream,
                        params.as_mut_ptr(),
                        ptr::null_mut(),
                    )
                },
                "cuLaunchKernel",
            )?;
        } else {
            self.drv.check(
                unsafe {
                    (self.drv.cuMemcpyHtoDAsync_v2)(
                        slot.d_hashdata,
                        slot.h_params.as_ptr() as *const c_void,
                        16 * std::mem::size_of::<u32>(),
                        self.stream,
                    )
                },
                "cuMemcpyHtoDAsync(hashdata)",
            )?;
            let wk_words = self.chunks.saturating_sub(1) * 80;
            if wk_words > 0 {
                self.drv.check(
                    unsafe {
                        (self.drv.cuMemcpyHtoDAsync_v2)(
                            slot.d_wk,
                            slot.h_params[16..].as_ptr() as *const c_void,
                            wk_words * std::mem::size_of::<u32>(),
                            self.stream,
                        )
                    },
                    "cuMemcpyHtoDAsync(wk)",
                )?;
            }
            let mut d_hashdata = slot.d_hashdata;
            let mut d_wk = slot.d_wk;
            let mut params: [*mut c_void; 7] = [
                &mut d_hashdata as *mut CUdeviceptr as *mut c_void,
                &mut d_wk as *mut CUdeviceptr as *mut c_void,
                &mut d_result as *mut CUdeviceptr as *mut c_void,
                &mut ts_min as *mut u32 as *mut c_void,
                &mut ts_max as *mut u32 as *mut c_void,
                &mut total_threads as *mut u32 as *mut c_void,
                &mut one as *mut u32 as *mut c_void,
            ];
            self.drv.check(
                unsafe {
                    (self.drv.cuLaunchKernel)(
                        self.func,
                        self.grid_dim,
                        1,
                        1,
                        self.block_dim,
                        1,
                        1,
                        0,
                        self.stream,
                        params.as_mut_ptr(),
                        ptr::null_mut(),
                    )
                },
                "cuLaunchKernel",
            )?;
        }

        self.drv.check(
            unsafe {
                (self.drv.cuMemcpyDtoHAsync_v2)(
                    slot.h_result as *mut c_void,
                    slot.d_result,
                    2 * std::mem::size_of::<u32>(),
                    self.stream,
                )
            },
            "cuMemcpyDtoHAsync(result)",
        )?;
        self.drv.check(
            unsafe { (self.drv.cuEventRecord)(slot.event, self.stream) },
            "cuEventRecord",
        )?;
        Ok(())
    }

    pub fn wait(&mut self, slot_idx: usize) -> Result<[u32; 2]> {
        let slot = &mut self.slots[slot_idx];
        self.drv.check(
            unsafe { (self.drv.cuEventSynchronize)(slot.event) },
            "cuEventSynchronize",
        )?;
        slot.in_flight = false;
        let res = unsafe { *slot.h_result };
        if res[0] != 0 {
            slot.last_hit = true;
        }
        Ok(res)
    }
}

impl Drop for CudaRunner {
    fn drop(&mut self) {
        if self.ctx.is_null() {
            return;
        }
        let _ = unsafe { (self.drv.cuCtxSetCurrent)(self.ctx) };

        let any_in_flight = self.slots.iter().any(|s| s.in_flight);
        let mut drained = true;
        if any_in_flight && !self.stream.is_null() {
            let sync = unsafe { (self.drv.cuStreamSynchronize)(self.stream) };
            if sync != CUDA_SUCCESS {
                drained = false;
                log::error!(
                    "CUDA stream synchronize failed during cleanup, retaining host buffers: {}",
                    self.drv.error_message(sync)
                );
            }
        }

        for slot in self.slots.drain(..) {
            if !slot.event.is_null() {
                let _ = unsafe { (self.drv.cuEventDestroy_v2)(slot.event) };
            }
            if drained {
                if !slot.h_result.is_null() {
                    let _ = unsafe { (self.drv.cuMemFreeHost)(slot.h_result as *mut c_void) };
                }
                if slot.d_result != 0 {
                    let _ = unsafe { (self.drv.cuMemFree_v2)(slot.d_result) };
                }
                if slot.d_hashdata != 0 {
                    let _ = unsafe { (self.drv.cuMemFree_v2)(slot.d_hashdata) };
                }
                if slot.d_wk != 0 {
                    let _ = unsafe { (self.drv.cuMemFree_v2)(slot.d_wk) };
                }
            } else {
                // Keep backing host memory alive if the driver may still access it.
                std::mem::forget(slot.h_params);
            }
        }

        if drained {
            if !self.stream.is_null() {
                let _ = unsafe { (self.drv.cuStreamDestroy_v2)(self.stream) };
            }
            if !self.module.is_null() {
                let _ = unsafe { (self.drv.cuModuleUnload)(self.module) };
            }
            let _ = unsafe { (self.drv.cuCtxDestroy_v2)(self.ctx) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precompute_wk_matches_sha1_schedule_plus_constants() {
        // Two chunks: chunk 0 is ignored by precompute_wk, chunk 1 is expanded.
        let mut data = vec![0u32; 32];
        for (i, w) in data[16..32].iter_mut().enumerate() {
            *w = 0x1111_0000u32 + i as u32;
        }
        let wk = precompute_wk(&data, 2);
        assert_eq!(wk.len(), 80);
        assert_eq!(wk[0], data[16].wrapping_add(0x5A82_7999));
        let w16 = (data[16 + 13] ^ data[16 + 8] ^ data[16 + 2] ^ data[16]).rotate_left(1);
        assert_eq!(wk[16], w16.wrapping_add(0x5A82_7999));
        let mut expected_w = [0u32; 80];
        expected_w[..16].copy_from_slice(&data[16..32]);
        for t in 16..80 {
            expected_w[t] = (expected_w[t - 3] ^ expected_w[t - 8] ^ expected_w[t - 14] ^ expected_w[t - 16]).rotate_left(1);
        }
        assert_eq!(wk[79], expected_w[79].wrapping_add(0xCA62_C1D6));
    }
}
