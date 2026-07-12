import os
import sys
import shutil

def main():
    if len(sys.argv) < 3:
        print("Usage: setup_test_env.py <avb_dir> <target_dir>")
        sys.exit(1)

    avb_dir = sys.argv[1]
    target_dir = sys.argv[2]

    # Create target directory test/
    test_dir_dst = os.path.join(target_dir, "test")
    if os.path.exists(test_dir_dst):
        if os.path.islink(test_dir_dst):
            os.unlink(test_dir_dst)
        elif os.path.isdir(test_dir_dst):
            shutil.rmtree(test_dir_dst)
        else:
            os.remove(test_dir_dst)
    os.makedirs(test_dir_dst)

    # Symlink all entries in avb_dir/test to test_dir_dst
    test_dir_src = os.path.join(avb_dir, "test")
    for name in os.listdir(test_dir_src):
        src_path = os.path.join(test_dir_src, name)
        dst_path = os.path.join(test_dir_dst, name)
        if os.path.exists(dst_path) or os.path.islink(dst_path):
            if os.path.isdir(dst_path) and not os.path.islink(dst_path):
                shutil.rmtree(dst_path)
            else:
                os.remove(dst_path)
        os.symlink(src_path, dst_path)

    # Symlink avbtool.py
    avbtool_src = os.path.join(avb_dir, "avbtool.py")
    avbtool_dst = os.path.join(target_dir, "avbtool.py")
    if os.path.exists(avbtool_dst) or os.path.islink(avbtool_dst):
        os.remove(avbtool_dst)
    os.symlink(avbtool_src, avbtool_dst)

    print("Test environment assets setup successfully.")

if __name__ == "__main__":
    main()
