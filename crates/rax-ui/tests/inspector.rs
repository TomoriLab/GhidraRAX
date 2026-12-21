use std::process::Command;

#[test]
fn identifies_the_inspector_without_a_display() {
    let result = Command::new(env!("CARGO_BIN_EXE_rax-ui"))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        format!("rax-ui {}", env!("CARGO_PKG_VERSION")),
        "inspector-version"
    );
}
