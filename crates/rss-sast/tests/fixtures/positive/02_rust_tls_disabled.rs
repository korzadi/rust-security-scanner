pub struct ClientBuilder;

impl ClientBuilder {
    pub fn insecure(self) -> Self {
        self.danger_accept_invalid_certs(true)
    }
}
