extern crate libavb_rs;

extern "C" {
    pub fn run_all_gtests() -> std::os::raw::c_int;
}
