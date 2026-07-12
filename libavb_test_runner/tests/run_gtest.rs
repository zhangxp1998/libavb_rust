use std::env;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn setup_test_assets() {
    let exe_path = env::current_exe().expect("failed to get current exe path");
    let exe_dir = exe_path
        .parent()
        .expect("failed to get parent directory of exe");

    let avb_dir = Path::new("/usr/local/google/home/zhangkelvin/Downloads/avb");

    // Symlink avbtool.py
    let avbtool_src = avb_dir.join("avbtool.py");
    let avbtool_dst = exe_dir.join("avbtool.py");
    if avbtool_dst.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&avbtool_dst);
    }
    symlink(&avbtool_src, &avbtool_dst).expect("failed to symlink avbtool.py");

    // Create test directory if it doesn't exist
    let test_dir_dst = exe_dir.join("test");
    if !test_dir_dst.exists() {
        fs::create_dir(&test_dir_dst).expect("failed to create test directory");
    }

    // Symlink all entries in avb_dir/test to test_dir_dst
    let test_dir_src = avb_dir.join("test");
    if let Ok(entries) = fs::read_dir(test_dir_src) {
        for entry in entries.flatten() {
            let src_path = entry.path();
            let file_name = src_path.file_name().unwrap();
            let dst_path = test_dir_dst.join(file_name);
            if dst_path.symlink_metadata().is_ok() {
                // If it is a directory (and not a symlink), we should remove it recursively,
                // but since it should only be a symlink or a file, remove_file is fine.
                // To be safe, if it's a directory and not a symlink, we remove_dir_all.
                let md = dst_path.symlink_metadata().unwrap();
                if md.is_dir() && !md.file_type().is_symlink() {
                    let _ = fs::remove_dir_all(&dst_path);
                } else {
                    let _ = fs::remove_file(&dst_path);
                }
            }
            symlink(&src_path, &dst_path).expect("failed to symlink test entry");
        }
    }

    // Add fec tool to PATH
    let fec_dir = "/usr/local/google/home/zhangkelvin/uefi-gbl-mainline/prebuilts/kernel-build-tools/linux_musl-x86/bin";
    if let Some(path) = env::var_os("PATH") {
        let mut paths = env::split_paths(&path).collect::<Vec<_>>();
        paths.insert(0, std::path::PathBuf::from(fec_dir));
        let new_path = env::join_paths(paths).unwrap();
        env::set_var("PATH", &new_path);
    }
    env::set_current_dir(exe_dir).expect("failed to set current dir to exe_dir");
}

#[test]
fn test_run_all_gtests() {
    setup_test_assets();
    
    let exe_path = env::current_exe().expect("failed to get current exe path");
    let exe_dir = exe_path
        .parent()
        .expect("failed to get parent directory of exe")
        .to_path_buf();

    let exe_dir_clone = exe_dir.clone();
    let _monitor_handle = std::thread::spawn(move || {
        let mut existed = true;
        for _ in 0..100000 {
            let exists = exe_dir_clone.exists();
            if !exists && existed {
                eprintln!("MONITOR: exe_dir {:?} has DISAPPEARED!", exe_dir_clone);
                existed = false;
            } else if exists && !existed {
                eprintln!("MONITOR: exe_dir {:?} has REAPPEARED!", exe_dir_clone);
                existed = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });

    let rc = unsafe { libavb_test_runner::run_all_gtests() };
    
    // We don't join the monitor thread to avoid blocking if the test finished fast,
    // but the test runner process will exit anyway.
    
    assert_eq!(rc, 0, "GTests failed with exit code {}", rc);
}
