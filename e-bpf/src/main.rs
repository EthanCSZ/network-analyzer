mod capture;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    capture::start_capture().await
}
