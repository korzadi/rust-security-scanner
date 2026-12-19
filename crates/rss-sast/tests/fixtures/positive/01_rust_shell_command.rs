use std::process::Command;

pub fn invoke_shell(command: &str) {
    let _ = Command::new("sh").arg("-c").arg(command);
}
