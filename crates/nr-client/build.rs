fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=app.rc");
        println!("cargo:rerun-if-changed=../../assets/nr-icon.ico");
        let out_dir = std::env::var("OUT_DIR").unwrap();
        let res = format!("{out_dir}/app.res");
        if let Ok(status) = std::process::Command::new("rc.exe")
            .args(["/nologo", "/fo", &res, "app.rc"])
            .status()
        {
            if status.success() {
                println!("cargo:rustc-link-arg-bins={res}");
            }
        }
    }
}
