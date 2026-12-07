//! Compile opendroneid-core-c (opendroneid.c + wifi.c) et la cale `cale.c` en une bibliothèque
//! statique, liée aux tests de rid-trames.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=ODID_SRC");
    println!("cargo:rerun-if-changed=cale.c");

    let racine = match env::var("ODID_SRC") {
        Ok(chemin) => PathBuf::from(chemin),
        Err(_) => PathBuf::from(env::var("HOME").expect("HOME non défini"))
            .join("depots/opendroneid-core-c"),
    };
    let lib = racine.join("libopendroneid");
    assert!(
        lib.join("opendroneid.c").exists(),
        "opendroneid-core-c introuvable dans {} : cloner le dépôt ou définir ODID_SRC",
        racine.display()
    );

    cc::Build::new()
        .file(lib.join("opendroneid.c"))
        .file(lib.join("wifi.c"))
        .file("cale.c")
        .include(&lib)
        // Pas de printf dans la bibliothèque : on n'en a pas besoin.
        .define("ODID_DISABLE_PRINTF", None)
        .warnings(false)
        .compile("opendroneid");

    // opendroneid.c appelle round() : bibliothèque mathématique.
    println!("cargo:rustc-link-lib=m");
}
