fn main() {
    #[cfg(windows)]
    {
        use std::{env, fs, path::PathBuf};
        let icon = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packaging/PagaLink.ico");
        println!("cargo:rerun-if-changed={}", icon.display());
        let rc = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("pagalink.rc");
        fs::write(
            &rc,
            format!(
                "1 ICON \"{}\"\n",
                icon.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        embed_resource::compile(rc, embed_resource::NONE)
            .manifest_optional()
            .unwrap();
    }
}
