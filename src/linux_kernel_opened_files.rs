use anyhow::Result;

use crate::image::MemoryImage;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_processes::LinuxProcessResult;

/// Expose process file references under the Volatility 2 kernel-opened-files name.
///
/// This currently provides the underlying open-file evidence but does not yet
/// compare referenced dentries with the global dentry/slab cache.
pub fn scan_linux_kernel_opened_files(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxFileDescriptorResult> {
    let mut result = scan_linux_file_descriptors(image, tasks, pid_filter, max_results)?;
    result.extractor = "linux-kernel-opened-files";
    result.limitations.push(
        "This view returns process file-descriptor references; Volatility 2 linux_kernel_opened_files also compares open-file and mapped-file dentries against the global dentry cache and filters regular positive-reference dentries absent from that cache.",
    );
    Ok(result)
}
