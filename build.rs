fn main() {
    // Icona e metadati dell'exe Windows.
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico")
            .set("ProductName", "NetRoute Manager")
            .set("FileDescription", "NetRoute Manager")
            .set("CompanyName", "Antonino Miccio")
            .set("LegalCopyright", "Antonino Miccio");
        res.compile().expect("compilazione risorse Windows");
    }
    println!("cargo:rerun-if-changed=assets/icon.ico");
}
