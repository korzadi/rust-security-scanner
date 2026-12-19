use std::process::Command;

// unsafe { *pointer = 1; }
// Command::new("sh").arg("-c").arg(user_input)
// builder.danger_accept_invalid_certs(true)
// Sha1::new()

pub fn safe_call() -> std::io::Result<()> {
    let _ = Command::new("git").arg("status").status()?;
    let _ = Command::new("bashful");
    let _ = builder.danger_accept_invalid_certs(false);
    let mut hasher = Sha256::new();
    let text = "unsafe { } Command::new(\"sh\") Sha1::new()";
    let _ = &mut hasher;
    let _ = text;
    Ok(())
}

fn read<'a>(input: &'a str) -> &'a str {
    input
}
