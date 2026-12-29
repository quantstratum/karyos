// SPDX-License-Identifier: Apache-2.0

//! Generates the codecs of `schema.xml`, as the build script of a user's crate
//! does.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=schema.xml");
    let xml = fs::read_to_string("schema.xml")?;
    let options = ironsbe_codegen::GeneratorOptions::default().with_panicking_setters(false);
    let code = ironsbe_codegen::generate_from_xml_with_options(&xml, options)?;
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    fs::write(out.join("schema.rs"), code)?;
    Ok(())
}
