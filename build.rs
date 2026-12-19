fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    // Icona e metadati solo per l'exe Windows (decide il target, non l'host).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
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
}
