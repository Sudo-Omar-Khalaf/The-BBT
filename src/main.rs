use clap::Parser;
use reconbot::cli::{parse_args, execute_command};
use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    // Parse command line arguments
    let cli = parse_args();
    
    // Setup logging based on verbosity
    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .init();
    }
    
    // Execute the command
    if let Err(e) = execute_command(&cli).await {
        if e.to_string().starts_with("NOT_IMPLEMENTED:") {
            // Print the NOT_IMPLEMENTED error and exit with code 1
            eprintln!("{}", e);
            std::process::exit(1);
        } else {
            // Print other errors and exit with code 1
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    }
    
    Ok(())
}
