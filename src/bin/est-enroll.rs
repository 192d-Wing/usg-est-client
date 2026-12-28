// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! EST Enrollment Command-Line Tool
//!
//! A comprehensive CLI for certificate enrollment, renewal, and management
//! using the EST (Enrollment over Secure Transport) protocol (RFC 7030).
//!
//! # Usage
//!
//! ```text
//! est-enroll [OPTIONS] <COMMAND>
//!
//! Commands:
//!   enroll    Perform certificate enrollment
//!   renew     Renew a certificate that is due
//!   status    Show current certificate status
//!   check     Verify EST server connectivity
//!   export    Export certificate to file
//!   config    Configuration management
//!   diagnose  Run connectivity diagnostics
//!   ca-info   Display CA certificate information
//!   cert-info Display enrolled certificate details
//!   test-csr  Generate and display CSR without enrolling
//!
//! Options:
//!   -c, --config <PATH>   Path to configuration file
//!   -s, --server <URL>    Override EST server URL
//!   -v, --verbose         Enable verbose output
//!   -q, --quiet           Suppress non-error output
//!   --dry-run             Show what would happen without making changes
//!   -h, --help            Print help
//!   -V, --version         Print version
//! ```
//!
//! # Examples
//!
//! ```bash
//! # Enroll with default configuration
//! est-enroll enroll --key-file machine.key --cert-file machine.pem
//!
//! # Renew that certificate when it is due, with a new key
//! est-enroll renew --key-file machine.key --cert-file machine.pem --new-key
//!
//! # Check server connectivity
//! est-enroll check --server https://est.example.com
//!
//! # View certificate status
//! est-enroll status
//!
//! # Validate configuration file
//! est-enroll config validate --config /path/to/config.toml
//!
//! # Run full diagnostics
//! est-enroll diagnose --server https://est.example.com
//! ```

#[path = "est_enroll/files.rs"]
mod files;

use clap::{Parser, Subcommand};
use files::CertificateFiles;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use usg_est_client::EnrollmentResultV2;
use usg_est_client::auto_enroll::AutoEnrollConfig;
use usg_est_client::csr::CsrBuilder;

/// EST Enrollment Command-Line Tool
#[derive(Parser)]
#[command(name = "est-enroll")]
#[command(author = "U.S. Federal Government")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Certificate enrollment using EST (RFC 7030)", long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Override EST server URL
    #[arg(short, long, global = true, value_name = "URL")]
    server: Option<String>,

    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress non-error output
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Show what would happen without making changes
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Perform certificate enrollment
    Enroll {
        #[command(flatten)]
        files: FileArgs,

        /// Replace the key and certificate files if they exist
        #[arg(short, long)]
        force: bool,

        /// Subject Common Name (overrides config)
        #[arg(long, value_name = "CN")]
        common_name: Option<String>,

        /// Subject Alternative Names (DNS)
        #[arg(long = "san-dns", value_name = "DNS")]
        san_dns: Vec<String>,

        /// Subject Alternative Names (IP)
        #[arg(long = "san-ip", value_name = "IP")]
        san_ip: Vec<IpAddr>,
    },

    /// Renew a certificate that is due
    Renew {
        #[command(flatten)]
        files: FileArgs,

        /// Force renewal even if not due
        #[arg(short, long)]
        force: bool,

        /// Generate new key pair (vs. reusing existing)
        #[arg(long)]
        new_key: bool,
    },

    /// Show current certificate status
    Status {
        /// Show detailed certificate information
        #[arg(short, long)]
        detailed: bool,

        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },

    /// Verify EST server connectivity
    Check {
        /// Test authentication
        #[arg(long)]
        test_auth: bool,

        /// Timeout in seconds
        #[arg(long, default_value = "30")]
        timeout: u64,

        /// Skip TLS certificate verification (insecure, for testing only)
        #[arg(long)]
        insecure: bool,
    },

    /// Export certificate to file
    Export {
        /// Output file path
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,

        /// Export format (pem, der, pfx)
        #[arg(long, default_value = "pem")]
        format: ExportFormat,

        /// Include private key (requires password for PFX)
        #[arg(long)]
        include_key: bool,

        /// Password for PFX export
        #[arg(long)]
        password: Option<String>,
    },

    /// Configuration management
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Run connectivity diagnostics
    Diagnose {
        /// Include detailed TLS information
        #[arg(long)]
        tls_details: bool,

        /// Skip authentication test
        #[arg(long)]
        skip_auth: bool,

        /// Skip TLS certificate verification (insecure, for testing only)
        #[arg(long)]
        insecure: bool,
    },

    /// Display CA certificate information
    CaInfo {
        /// Show all certificates in chain
        #[arg(long)]
        full_chain: bool,

        /// Output format (text, json, pem)
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },

    /// Display enrolled certificate details
    CertInfo {
        /// Certificate thumbprint (default: current enrolled cert)
        #[arg(long)]
        thumbprint: Option<String>,

        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },

    /// Generate and display CSR without enrolling
    TestCsr {
        /// Output format (text, pem, der)
        #[arg(long, default_value = "pem")]
        format: CsrFormat,

        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct FileArgs {
    /// Private key file (PEM, not encrypted)
    #[arg(long, value_name = "PATH")]
    key_file: PathBuf,

    /// Certificate file (PEM), with the other certificates that the server sends
    #[arg(long, value_name = "PATH")]
    cert_file: PathBuf,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Validate configuration file
    Validate,

    /// Display effective configuration
    Show {
        /// Show expanded variables
        #[arg(long)]
        expanded: bool,

        /// Output format (text, json, toml)
        #[arg(long, default_value = "toml")]
        format: ConfigFormat,
    },

    /// Generate default configuration file
    Init {
        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Overwrite existing file
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum OutputFormat {
    #[default]
    Text,
    Json,
    Pem,
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum ExportFormat {
    #[default]
    Pem,
    Der,
    Pfx,
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum CsrFormat {
    Text,
    #[default]
    Pem,
    Der,
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum ConfigFormat {
    Text,
    Json,
    #[default]
    Toml,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Initialize logging
    let log_level = if cli.quiet {
        tracing::Level::ERROR
    } else if cli.verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };

    tracing_subscriber::fmt()
        .with_max_level(log_level)
        .with_target(false)
        .init();

    // Create runtime for async operations
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // Run the command
    let result = runtime.block_on(run_command(cli));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn run_command(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match &cli.command {
        Commands::Enroll {
            files,
            force,
            common_name,
            san_dns,
            san_ip,
        } => {
            cmd_enroll(
                &cli,
                files,
                *force,
                common_name.clone(),
                san_dns.clone(),
                san_ip.clone(),
            )
            .await
        }
        Commands::Renew {
            files,
            force,
            new_key,
        } => cmd_renew(&cli, files, *force, *new_key).await,
        Commands::Status { detailed, format } => cmd_status(&cli, *detailed, *format).await,
        Commands::Check {
            test_auth,
            timeout,
            insecure,
        } => cmd_check(&cli, *test_auth, *timeout, *insecure).await,
        Commands::Export {
            output,
            format,
            include_key,
            password,
        } => {
            cmd_export(
                &cli,
                output.clone(),
                *format,
                *include_key,
                password.clone(),
            )
            .await
        }
        Commands::Config { action } => cmd_config(&cli, action).await,
        Commands::Diagnose {
            tls_details,
            skip_auth,
            insecure,
        } => cmd_diagnose(&cli, *tls_details, *skip_auth, *insecure).await,
        Commands::CaInfo { full_chain, format } => cmd_ca_info(&cli, *full_chain, *format).await,
        Commands::CertInfo { thumbprint, format } => {
            cmd_cert_info(&cli, thumbprint.clone(), *format).await
        }
        Commands::TestCsr { format, output } => cmd_test_csr(&cli, *format, output.clone()).await,
    }
}

// ============================================================================
// Command Implementations
// ============================================================================

/// Say that the key will not be where the configuration asks for it.
fn warn_cng_provider(config: &AutoEnrollConfig) {
    if config.storage.cng_provider.is_some() {
        eprintln!(
            "Warning: est-enroll ignores storage.cng_provider and makes the key in software. \
             Only the Windows service uses it."
        );
    }
}

/// The certificate request that the `[certificate]` section describes. The keys are ECDSA
/// P-384, whatever `certificate.key.algorithm` says.
fn certificate_request(config: &AutoEnrollConfig) -> CsrBuilder {
    use usg_est_client::auto_enroll::{ExtendedKeyUsage, KeyUsage};

    let certificate = &config.certificate;
    let mut builder = CsrBuilder::new().common_name(&certificate.common_name);
    if let Some(ref organization) = certificate.organization {
        builder = builder.organization(organization);
    }
    if let Some(ref unit) = certificate.organizational_unit {
        builder = builder.organizational_unit(unit);
    }
    if let Some(ref country) = certificate.country {
        builder = builder.country(country);
    }
    if let Some(ref state) = certificate.state {
        builder = builder.state(state);
    }
    if let Some(ref locality) = certificate.locality {
        builder = builder.locality(locality);
    }
    if let Some(ref san) = certificate.san {
        builder = san.dns.iter().fold(builder, CsrBuilder::san_dns);
        builder = san.ip.iter().copied().fold(builder, CsrBuilder::san_ip);
        builder = san.email.iter().fold(builder, CsrBuilder::san_email);
        builder = san.uri.iter().fold(builder, CsrBuilder::san_uri);
    }
    if let Some(ref extensions) = certificate.extensions {
        for usage in &extensions.key_usage {
            builder = match usage {
                KeyUsage::DigitalSignature => builder.key_usage_digital_signature(),
                KeyUsage::KeyEncipherment => builder.key_usage_key_encipherment(),
                KeyUsage::KeyAgreement => builder.key_usage_key_agreement(),
                _ => builder, // refused by AutoEnrollConfig::validate
            };
        }
        for usage in &extensions.extended_key_usage {
            builder = match usage {
                ExtendedKeyUsage::ClientAuth => builder.extended_key_usage_client_auth(),
                ExtendedKeyUsage::ServerAuth => builder.extended_key_usage_server_auth(),
                _ => builder, // refused by AutoEnrollConfig::validate
            };
        }
    }
    builder
}

/// Private key files need access rights that this program can set and check.
fn require_key_files() -> Result<(), Box<dyn std::error::Error>> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err(
            "est-enroll saves private keys on Linux and macOS only. On Windows, use the service \
             est-autoenroll-service, which keeps them in the key store"
                .into(),
        )
    }
}

/// A request for the same subject, names and usages as this certificate (RFC 7030 Section
/// 4.2.2). The CA may have changed what the configuration asked for.
fn renewal_request(
    certificate: &x509_cert::Certificate,
    key: &rcgen::KeyPair,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use const_oid::db::{rfc5280, rfc5912};
    use der::{Any, Decode, Encode, asn1::BitString, asn1::SetOfVec};
    use rcgen::{PublicKeyData, SigningKey};
    use x509_cert::{attr::Attribute, request, spki};

    let algorithm = key.algorithm();
    let oid = if *algorithm == rcgen::PKCS_ECDSA_P384_SHA384 {
        rfc5912::ECDSA_WITH_SHA_384
    } else if *algorithm == rcgen::PKCS_ECDSA_P256_SHA256 {
        rfc5912::ECDSA_WITH_SHA_256
    } else {
        return Err("Only ECDSA P-256 and P-384 keys can be used again: use --new-key".into());
    };

    let copied = [
        rfc5280::ID_CE_SUBJECT_ALT_NAME,
        rfc5280::ID_CE_KEY_USAGE,
        rfc5280::ID_CE_EXT_KEY_USAGE,
    ];
    let current = certificate.tbs_certificate();
    let extensions: Vec<_> = current
        .extensions()
        .into_iter()
        .flatten()
        .filter(|extension| copied.contains(&extension.extn_id))
        .cloned()
        .collect();
    let mut attributes = SetOfVec::new();
    if !extensions.is_empty() {
        let value = Any::from_der(&extensions.to_der()?)?;
        attributes.insert(Attribute {
            oid: rfc5912::ID_EXTENSION_REQ,
            values: SetOfVec::try_from(vec![value])?,
        })?;
    }
    let info = request::CertReqInfo {
        version: request::Version::V1,
        subject: current.subject().clone(),
        public_key: spki::SubjectPublicKeyInfoOwned::from_der(&key.subject_public_key_info())?,
        attributes,
    };
    let signature = key.sign(&info.to_der()?)?;
    let request = request::CertReq {
        info,
        algorithm: spki::AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        signature: BitString::from_bytes(&signature)?,
    };
    Ok(request.to_der()?)
}

/// Save an issued certificate, or say how to go on.
fn finish(
    result: EnrollmentResultV2,
    files: &CertificateFiles,
    paths: &FileArgs,
    is_new_key: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use der::{Encode, EncodePem};

    let (certificate, intermediates) = match result {
        EnrollmentResultV2::Issued {
            certificate,
            intermediates,
        } => (certificate, intermediates),
        EnrollmentResultV2::Pending { retry_after } => {
            println!("Pending - approval required");
            println!("  Retry after: {} seconds", retry_after.as_secs());
            println!("Then run the same command again: it uses the same private key.");
            return Ok(());
        }
    };
    // A working certificate must not be replaced by one that is useless.
    if seconds_left(&certificate)? <= 0 {
        return Err("The server issued a certificate that has expired. It is not saved".into());
    }
    let mut pem = String::new();
    for certificate in std::iter::once(&*certificate).chain(&intermediates) {
        pem.push_str(&certificate.to_pem(der::pem::LineEnding::LF)?);
    }
    files.install(&pem, is_new_key)?;

    println!("Certificate issued successfully!");
    println!(
        "  Thumbprint: {}",
        compute_thumbprint(&certificate.to_der()?)
    );
    if let Some(cn) = get_certificate_cn(&certificate) {
        println!("  Subject: {}", cn);
    }
    println!("  Private key: {}", paths.key_file.display());
    println!("  Certificate: {}", paths.cert_file.display());
    Ok(())
}

const INTERRUPTED: &str = "Finished the installation of the last run, which was interrupted.";

async fn cmd_enroll(
    cli: &Cli,
    paths: &FileArgs,
    force: bool,
    common_name: Option<String>,
    san_dns: Vec<String>,
    san_ip: Vec<IpAddr>,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    require_key_files()?;

    if cli.dry_run {
        println!("DRY RUN: Would perform certificate enrollment");
        println!("  Private key: {}", paths.key_file.display());
        println!("  Certificate: {}", paths.cert_file.display());
        println!("  Force: {}", force);
        if let Some(ref cn) = common_name {
            println!("  Common Name: {}", cn);
        }
        if !san_dns.is_empty() {
            println!("  DNS SANs: {:?}", san_dns);
        }
        if !san_ip.is_empty() {
            println!("  IP SANs: {:?}", san_ip);
        }
        return Ok(());
    }

    // Load configuration
    let mut loader = ConfigLoader::new();
    if let Some(ref path) = cli.config {
        loader = loader.with_path(path);
    }

    let mut config = loader.load()?;

    // Apply overrides
    if let Some(ref server) = cli.server {
        config.server.url = server.clone();
    }
    if let Some(ref cn) = common_name {
        config.certificate.common_name = cn.clone();
    }
    if !san_dns.is_empty() || !san_ip.is_empty() {
        let san = config.certificate.san.get_or_insert_default();
        if !san_dns.is_empty() {
            san.dns = san_dns;
        }
        if !san_ip.is_empty() {
            san.ip = san_ip;
        }
    }

    // Validate configuration
    config.validate()?;

    let (files, is_finished) = CertificateFiles::open(&paths.key_file, &paths.cert_file)?;
    if is_finished {
        println!("{INTERRUPTED}");
        if !force {
            return Ok(());
        }
    }
    if !force && files.exist() {
        return Err(format!(
            "{} or {} exists. Use 'est-enroll renew' to renew the certificate, or --force to \
             replace both files",
            paths.key_file.display(),
            paths.cert_file.display()
        )
        .into());
    }

    warn_cng_provider(&config);

    println!("Starting certificate enrollment...");
    println!("  Server: {}", config.server.url);
    println!("  Common Name: {}", config.certificate.common_name);

    // Build EST client configuration
    let est_config = config.to_est_client_config()?;

    // Create EST client
    let client = usg_est_client::EstClient::new(est_config).await?;

    // Fetch CA certificates first
    println!("Fetching CA certificates...");
    let ca_certs = client.get_ca_certs().await?;
    println!("  Retrieved {} CA certificate(s)", ca_certs.len());

    let key = files.new_key()?;
    let csr = certificate_request(&config).build_with_key(&key)?;

    println!("Submitting enrollment request...");
    let result = client.simple_enroll_v2(&csr).await?;
    finish(result, &files, paths, true)
}

/// Seconds until this certificate expires.
fn seconds_left(certificate: &x509_cert::Certificate) -> Result<i64, Box<dyn std::error::Error>> {
    let not_after = certificate.tbs_certificate().validity().not_after;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(i64::try_from(not_after.to_unix_duration().as_secs())?
        .saturating_sub(i64::try_from(now.as_secs())?))
}

async fn cmd_renew(
    cli: &Cli,
    paths: &FileArgs,
    force: bool,
    new_key: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    require_key_files()?;

    if cli.dry_run {
        println!("DRY RUN: Would perform certificate renewal");
        println!("  Private key: {}", paths.key_file.display());
        println!("  Certificate: {}", paths.cert_file.display());
        println!("  Force: {}", force);
        println!("  New key: {}", new_key);
        return Ok(());
    }

    // Load configuration
    let mut loader = ConfigLoader::new();
    if let Some(ref path) = cli.config {
        loader = loader.with_path(path);
    }

    let mut config = loader.load()?;

    if let Some(ref server) = cli.server {
        config.server.url = server.clone();
    }

    config.validate()?;

    let (files, is_finished) = CertificateFiles::open(&paths.key_file, &paths.cert_file)?;
    if is_finished {
        println!("{INTERRUPTED}");
    }
    let current = files::load_certificate(&paths.cert_file)?;
    let current_key = files::load_key(&paths.key_file)?;
    if !files::is_pair(&current, &current_key) {
        return Err(format!(
            "The first certificate in {} is not for the key in {}",
            paths.cert_file.display(),
            paths.key_file.display()
        )
        .into());
    }
    let days = seconds_left(&current)?.div_euclid(86_400);
    let threshold = config.renewal.threshold_days;
    if !force && days > i64::from(threshold) {
        println!("Not due: the certificate is valid for {days} more days.");
        println!("It is renewed from {threshold} days before. Use --force to renew it now.");
        return Ok(());
    }
    if !new_key && files::is_open_to_others(&paths.key_file) {
        eprintln!(
            "Warning: other users may have access to {}",
            paths.key_file.display()
        );
    }

    warn_cng_provider(&config);

    println!("Starting certificate renewal...");
    println!("  Server: {}", config.server.url);

    let client = usg_est_client::EstClient::new(config.to_est_client_config()?).await?;

    let key = if new_key {
        files.new_key()?
    } else {
        current_key
    };
    let csr = renewal_request(&current, &key)?;

    println!("Submitting re-enrollment request...");
    let result = client.simple_reenroll_v2(&csr).await?;
    if let EnrollmentResultV2::Issued { certificate, .. } = &result
        && seconds_left(certificate)? < seconds_left(&current)?
    {
        eprintln!("Warning: the new certificate expires earlier than the current one");
    }
    finish(result, &files, paths, new_key)
}

async fn cmd_status(
    cli: &Cli,
    detailed: bool,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    // Load configuration to find certificate
    let mut loader = ConfigLoader::new();
    if let Some(ref path) = cli.config {
        loader = loader.with_path(path);
    }

    match loader.load() {
        Ok(config) => {
            println!("Configuration: OK");
            println!("  Server: {}", config.server.url);
            println!("  Common Name: {}", config.certificate.common_name);

            // Check certificate status
            // This is a simplified version - full implementation would check cert store
            println!();
            println!("Certificate Status:");
            println!("  Status: Not enrolled (certificate store access requires Windows)");

            if detailed {
                println!();
                println!("Renewal Configuration:");
                println!("  Enabled: {}", config.renewal.enabled);
                println!("  Threshold: {} days", config.renewal.threshold_days);
                println!(
                    "  Check Interval: {} hours",
                    config.renewal.check_interval_hours
                );
            }
        }
        Err(e) => {
            println!("Configuration: Error");
            println!("  {}", e);
            println!();
            println!("Certificate Status: Unknown (no configuration)");
        }
    }

    let _ = format; // Would use for JSON output
    Ok(())
}

async fn cmd_check(
    cli: &Cli,
    test_auth: bool,
    timeout: u64,
    insecure: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    println!("Checking EST server connectivity...");
    println!();

    // Get server URL
    let server_url = if let Some(ref server) = cli.server {
        server.clone()
    } else {
        let mut loader = ConfigLoader::new();
        if let Some(ref path) = cli.config {
            loader = loader.with_path(path);
        }
        match loader.load() {
            Ok(config) => config.server.url,
            Err(_) => {
                return Err(
                    "No server URL provided. Use --server or configure in config file.".into(),
                );
            }
        }
    };

    println!("Server: {}", server_url);
    println!("Timeout: {} seconds", timeout);

    // Validate insecure flag usage
    if insecure {
        validate_insecure_usage(&server_url).await?;
        println!("WARNING: TLS certificate verification disabled (insecure mode)");
    }
    println!();

    // Parse URL
    let url = url::Url::parse(&server_url)?;

    // DNS resolution
    print!("DNS Resolution... ");
    let host = url.host_str().ok_or("Invalid URL: no host")?;
    match tokio::net::lookup_host(format!("{}:{}", host, url.port().unwrap_or(443))).await {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            println!("OK ({} address(es))", addrs.len());
            for addr in &addrs {
                println!("  {}", addr);
            }
        }
        Err(e) => {
            println!("FAILED");
            println!("  Error: {}", e);
            return Err("DNS resolution failed".into());
        }
    }

    // TCP connectivity
    print!("TCP Connection... ");
    let addr = format!("{}:{}", host, url.port().unwrap_or(443));
    match tokio::time::timeout(
        std::time::Duration::from_secs(timeout),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(_)) => println!("OK"),
        Ok(Err(e)) => {
            println!("FAILED");
            println!("  Error: {}", e);
            return Err("TCP connection failed".into());
        }
        Err(_) => {
            println!("TIMEOUT");
            return Err("TCP connection timed out".into());
        }
    }

    // EST server check
    print!("EST Server... ");

    // Build minimal config for testing
    let mut builder = usg_est_client::EstClientConfig::builder().server_url(&server_url)?;

    if insecure {
        builder = builder.trust_any_insecure();
    }

    let est_config = builder.build()?;

    let client = usg_est_client::EstClient::new(est_config).await?;

    match client.get_ca_certs().await {
        Ok(certs) => {
            println!("OK");
            println!("  CA certificates: {}", certs.len());
        }
        Err(e) => {
            println!("FAILED");
            println!("  Error: {}", e);
        }
    }

    if test_auth {
        println!();
        println!("Authentication test not yet implemented.");
    }

    println!();
    println!("Check complete.");
    Ok(())
}

async fn cmd_export(
    cli: &Cli,
    output: PathBuf,
    format: ExportFormat,
    include_key: bool,
    password: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    if cli.dry_run {
        println!("DRY RUN: Would export certificate");
        println!("  Output: {}", output.display());
        println!("  Format: {:?}", format);
        println!("  Include key: {}", include_key);
        return Ok(());
    }

    println!("Certificate export requires Windows certificate store access.");
    println!("This feature is not yet fully implemented on this platform.");

    let _ = (output, format, include_key, password);
    Ok(())
}

async fn cmd_config(cli: &Cli, action: &ConfigAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ConfigAction::Validate => {
            use usg_est_client::auto_enroll::ConfigLoader;

            let mut loader = ConfigLoader::new();
            if let Some(ref path) = cli.config {
                loader = loader.with_path(path);
            }

            println!("Validating configuration...");

            match loader.load() {
                Ok(config) => match config.validate() {
                    Ok(()) => {
                        println!("Configuration is valid.");
                        println!();
                        println!("Summary:");
                        println!("  Server: {}", config.server.url);
                        println!("  Common Name: {}", config.certificate.common_name);
                        println!("  Trust Mode: {:?}", config.trust.mode);
                        println!("  Auth Method: {:?}", config.authentication.method);
                        println!("  Renewal Enabled: {}", config.renewal.enabled);
                    }
                    Err(e) => {
                        println!("Configuration validation failed:");
                        println!("  {}", e);
                        return Err("Validation failed".into());
                    }
                },
                Err(e) => {
                    println!("Failed to load configuration:");
                    println!("  {}", e);
                    return Err("Failed to load configuration".into());
                }
            }
        }
        ConfigAction::Show { expanded, format } => {
            use usg_est_client::auto_enroll::ConfigLoader;

            let mut loader = ConfigLoader::new();
            if let Some(ref path) = cli.config {
                loader = loader.with_path(path);
            }

            match loader.load() {
                Ok(mut config) => {
                    if *expanded {
                        config.expand_variables()?;
                    }

                    match *format {
                        ConfigFormat::Toml => {
                            // Re-serialize to TOML
                            let toml_str = toml::to_string_pretty(&config)?;
                            println!("{}", toml_str);
                        }
                        ConfigFormat::Json => {
                            let json_str = serde_json::to_string_pretty(&config)?;
                            println!("{}", json_str);
                        }
                        ConfigFormat::Text => {
                            println!("Server:");
                            println!("  URL: {}", config.server.url);
                            println!("  CA Label: {:?}", config.server.ca_label);
                            println!();
                            println!("Trust:");
                            println!("  Mode: {:?}", config.trust.mode);
                            println!("  CA Bundle: {:?}", config.trust.ca_bundle_path);
                            println!();
                            println!("Authentication:");
                            println!("  Method: {:?}", config.authentication.method);
                            println!();
                            println!("Certificate:");
                            println!("  Common Name: {}", config.certificate.common_name);
                            println!("  Organization: {:?}", config.certificate.organization);
                            if let Some(ref san) = config.certificate.san {
                                println!("  DNS SANs: {:?}", san.dns);
                            }
                            println!();
                            println!("Renewal:");
                            println!("  Enabled: {}", config.renewal.enabled);
                            println!("  Threshold: {} days", config.renewal.threshold_days);
                        }
                    }
                }
                Err(e) => {
                    println!("Failed to load configuration: {}", e);
                    return Err("Failed to load configuration".into());
                }
            }
        }
        ConfigAction::Init { output, force } => {
            use usg_est_client::auto_enroll::write_default_config;

            let output_path = output
                .clone()
                .unwrap_or_else(|| PathBuf::from("est-config.toml"));

            if output_path.exists() && !*force {
                return Err(format!(
                    "File already exists: {}. Use --force to overwrite.",
                    output_path.display()
                )
                .into());
            }

            if cli.dry_run {
                println!("DRY RUN: Would create configuration file");
                println!("  Path: {}", output_path.display());
                return Ok(());
            }

            write_default_config(&output_path)?;
            println!(
                "Created default configuration file: {}",
                output_path.display()
            );
            println!();
            println!("Edit the file to customize settings, then run:");
            println!(
                "  est-enroll config validate --config {}",
                output_path.display()
            );
        }
    }
    Ok(())
}

async fn cmd_diagnose(
    cli: &Cli,
    tls_details: bool,
    skip_auth: bool,
    insecure: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    println!("EST Enrollment Diagnostics");
    println!("==========================");
    println!();

    // Load configuration
    let mut loader = ConfigLoader::new();
    if let Some(ref path) = cli.config {
        loader = loader.with_path(path);
    }

    let config = match loader.load() {
        Ok(c) => {
            println!("[OK] Configuration loaded");
            Some(c)
        }
        Err(e) => {
            println!("[WARN] Configuration: {}", e);
            if cli.server.is_none() {
                return Err(
                    "No configuration available. Use --server to specify EST server.".into(),
                );
            }
            println!("Using --server override...");
            None
        }
    };

    let server_url = if let Some(ref server) = cli.server {
        server.clone()
    } else if let Some(ref cfg) = config {
        cfg.server.url.clone()
    } else {
        return Err("No server URL available".into());
    };
    println!();
    println!("Target Server: {}", server_url);

    // Validate insecure flag usage
    if insecure {
        if let Err(e) = validate_insecure_usage(&server_url).await {
            println!("[ERROR] {}", e);
            return Err(e);
        }
        println!("WARNING: TLS certificate verification disabled (insecure mode)");
    }
    println!();

    // Parse URL
    let url = url::Url::parse(&server_url)?;
    let host = url.host_str().ok_or("Invalid URL")?;
    let port = url.port().unwrap_or(443);

    // 1. DNS Resolution
    print!("1. DNS Resolution... ");
    match tokio::net::lookup_host(format!("{}:{}", host, port)).await {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            println!("[OK] {} address(es) found", addrs.len());
            for addr in &addrs {
                println!("   - {}", addr);
            }
        }
        Err(e) => {
            println!("[FAIL] {}", e);
        }
    }

    // 2. TCP Connectivity
    print!("2. TCP Connectivity (port {})... ", port);
    match tokio::net::TcpStream::connect(format!("{}:{}", host, port)).await {
        Ok(_) => println!("[OK]"),
        Err(e) => println!("[FAIL] {}", e),
    }

    // 3. TLS Handshake
    print!("3. TLS Handshake... ");
    let mut builder = usg_est_client::EstClientConfig::builder().server_url(server_url)?;

    if insecure {
        builder = builder.trust_any_insecure();
    }

    let est_config = builder.build()?;

    match usg_est_client::EstClient::new(est_config).await {
        Ok(client) => {
            println!("[OK]");

            if tls_details {
                println!("   TLS Version: 1.2 or higher (enforced)");
                println!("   Cipher Suite: (depends on server)");
            }

            // 4. EST Server Capabilities
            print!("4. EST Server Capabilities... ");
            match client.get_ca_certs().await {
                Ok(certs) => {
                    println!("[OK]");
                    println!("   - /cacerts: {} certificate(s)", certs.len());
                }
                Err(e) => {
                    println!("[FAIL] {}", e);
                }
            }

            // 5. CSR Attributes
            print!("5. CSR Attributes (/csrattrs)... ");
            match client.get_csr_attributes().await {
                Ok(attrs) => {
                    println!("[OK]");
                    println!("   - {} attribute(s)", attrs.oids().len());
                }
                Err(e) => {
                    if e.to_string().contains("501") || e.to_string().contains("Not Implemented") {
                        println!("[OK] Not implemented by server");
                    } else {
                        println!("[WARN] {}", e);
                    }
                }
            }

            // 6. Authentication test
            if !skip_auth {
                println!("6. Authentication Test... [SKIPPED] (requires credentials)");
            }
        }
        Err(e) => {
            println!("[FAIL] {}", e);
        }
    }

    println!();
    println!("Diagnostics complete.");
    Ok(())
}

async fn cmd_ca_info(
    cli: &Cli,
    full_chain: bool,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    // Get server URL
    let server_url = if let Some(ref server) = cli.server {
        server.clone()
    } else {
        let mut loader = ConfigLoader::new();
        if let Some(ref path) = cli.config {
            loader = loader.with_path(path);
        }
        loader.load()?.server.url
    };

    println!("Fetching CA certificates from {}...", server_url);
    println!();

    let est_config = usg_est_client::EstClientConfig::builder()
        .server_url(&server_url)?
        .build()?;

    let client = usg_est_client::EstClient::new(est_config).await?;
    let certs = client.get_ca_certs().await?;

    let count = if full_chain {
        certs.len()
    } else {
        1.min(certs.len())
    };

    match format {
        OutputFormat::Text => {
            println!("CA Certificates: {} total", certs.len());
            println!();
            for (i, cert) in certs.iter().take(count).enumerate() {
                println!("Certificate {}:", i + 1);
                if let Some(cn) = get_certificate_cn(cert) {
                    println!("  Subject: {}", cn);
                }
                use der::Encode;
                if let Ok(der) = cert.to_der() {
                    println!("  Thumbprint: {}", compute_thumbprint(&der));
                }
                println!();
            }
        }
        OutputFormat::Pem => {
            use base64::prelude::*;
            use der::Encode;
            for cert in certs.iter().take(count) {
                if let Ok(der) = cert.to_der() {
                    println!("-----BEGIN CERTIFICATE-----");
                    let b64 = BASE64_STANDARD.encode(&der);
                    for chunk in b64.as_bytes().chunks(64) {
                        println!("{}", std::str::from_utf8(chunk).unwrap_or(""));
                    }
                    println!("-----END CERTIFICATE-----");
                    println!();
                }
            }
        }
        OutputFormat::Json => {
            use der::Encode;
            let mut entries = Vec::new();
            for cert in certs.iter().take(count) {
                let mut entry = serde_json::Map::new();
                if let Some(cn) = get_certificate_cn(cert) {
                    entry.insert("subject".to_string(), serde_json::Value::String(cn));
                }
                if let Ok(der) = cert.to_der() {
                    entry.insert(
                        "thumbprint".to_string(),
                        serde_json::Value::String(compute_thumbprint(&der)),
                    );
                }
                entries.push(serde_json::Value::Object(entry));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Array(entries))?
            );
        }
    }

    Ok(())
}

async fn cmd_cert_info(
    cli: &Cli,
    thumbprint: Option<String>,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Certificate info requires access to certificate store.");
    println!("This feature is platform-specific.");

    if let Some(ref tp) = thumbprint {
        println!("Looking for certificate with thumbprint: {}", tp);
    } else {
        println!("Looking for currently enrolled certificate...");
    }

    let _ = (cli, format);
    println!();
    println!("Not yet implemented on this platform.");
    Ok(())
}

async fn cmd_test_csr(
    cli: &Cli,
    format: CsrFormat,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use usg_est_client::auto_enroll::ConfigLoader;

    // Load configuration
    let mut loader = ConfigLoader::new();
    if let Some(ref path) = cli.config {
        loader = loader.with_path(path);
    }

    let config = loader.load().ok();

    #[cfg(feature = "csr-gen")]
    {
        use base64::prelude::*;

        let common_name = config
            .as_ref()
            .map(|c| c.certificate.common_name.clone())
            .unwrap_or_else(|| "test.example.com".to_string());

        let builder = config.as_ref().map_or_else(
            || CsrBuilder::new().common_name(&common_name),
            certificate_request,
        );

        println!("Generating test CSR...");
        println!("  Common Name: {}", common_name);
        println!();

        let (csr_der, _key_pair) = builder.build()?;

        let output_str = match format {
            CsrFormat::Pem => {
                let b64 = BASE64_STANDARD.encode(&csr_der);
                let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                    pem.push('\n');
                }
                pem.push_str("-----END CERTIFICATE REQUEST-----\n");
                pem
            }
            CsrFormat::Der => {
                // For DER, we need to write binary
                if let Some(ref path) = output {
                    std::fs::write(path, &csr_der)?;
                    println!("DER-encoded CSR written to: {}", path.display());
                    return Ok(());
                } else {
                    return Err("DER format requires --output file".into());
                }
            }
            CsrFormat::Text => {
                format!(
                    "CSR Summary:\n  Subject: CN={}\n  Size: {} bytes\n  Format: PKCS#10\n",
                    common_name,
                    csr_der.len()
                )
            }
        };

        if let Some(ref path) = output {
            std::fs::write(path, &output_str)?;
            println!("CSR written to: {}", path.display());
        } else {
            println!("{}", output_str);
        }
    }

    #[cfg(not(feature = "csr-gen"))]
    {
        return Err("CSR generation feature not enabled".into());
    }

    Ok(())
}

// ============================================================================
// Helper Functions
// ============================================================================

fn compute_thumbprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(der);
    hash.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn get_certificate_cn(cert: &x509_cert::Certificate) -> Option<String> {
    use const_oid::db::rfc4519::CN;

    for atv in cert.tbs_certificate().subject().iter() {
        if atv.oid == CN
            && let Ok(s) = std::str::from_utf8(atv.value.value())
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Validate that --insecure flag is only used with the official RFC 7030 test server.
///
/// This prevents accidental use of --insecure with production servers.
/// Only allows: https://testrfc7030.com (resolves to 54.70.32.33)
async fn validate_insecure_usage(server_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    const ALLOWED_TEST_SERVER: &str = "testrfc7030.com";
    const ALLOWED_TEST_IP: &str = "54.70.32.33";

    // Parse URL to extract hostname
    let url = url::Url::parse(server_url)?;
    let host = url
        .host_str()
        .ok_or("Invalid URL: no host specified")?
        .to_lowercase();

    // Check if it's the allowed test server hostname
    if host == ALLOWED_TEST_SERVER {
        // Verify it resolves to the expected IP
        match tokio::net::lookup_host(format!("{}:{}", host, url.port().unwrap_or(443))).await {
            Ok(addrs) => {
                let resolved_ips: Vec<String> = addrs.map(|addr| addr.ip().to_string()).collect();

                if resolved_ips.iter().any(|ip| ip == ALLOWED_TEST_IP) {
                    // Valid: hostname matches and resolves to expected IP
                    return Ok(());
                } else {
                    return Err(format!(
                        "Security Error: --insecure flag can only be used with the official RFC 7030 test server.\n\
                         Server '{}' resolves to {:?}, but expected {}.\n\
                         \n\
                         For testing with other servers, use one of these options:\n\
                         1. Configure explicit trust: Add your CA certificate to the trust store\n\
                         2. Use bootstrap mode: See 'cargo run --example bootstrap'\n\
                         3. Contact your administrator for proper CA certificates",
                        host, resolved_ips, ALLOWED_TEST_IP
                    )
                    .into());
                }
            }
            Err(e) => {
                return Err(format!(
                    "Security Error: Failed to verify server identity: {}\n\
                     --insecure flag can only be used with verified test servers.",
                    e
                )
                .into());
            }
        }
    }

    // Check if it's the IP address directly
    if host == ALLOWED_TEST_IP {
        return Ok(());
    }

    // Not an allowed server
    Err(format!(
        "Security Error: --insecure flag is restricted to the official RFC 7030 test server only.\n\
         \n\
         Allowed server: https://{}\n\
         Your server:    {}\n\
         \n\
         The --insecure flag bypasses critical TLS security checks and is restricted\n\
         to prevent accidental use in production environments.\n\
         \n\
         For testing with '{}', use one of these secure alternatives:\n\
         1. Configure explicit trust with your CA certificate:\n\
            [trust]\n\
            mode = \"explicit\"\n\
            ca_bundle_path = \"/path/to/ca-bundle.pem\"\n\
         \n\
         2. Use bootstrap/TOFU mode for initial CA discovery:\n\
            cargo run --example bootstrap -- --server {}\n\
         \n\
         3. Add your CA to the system trust store\n\
         \n\
         For more information, see CONFIGURATION.md",
        ALLOWED_TEST_SERVER, server_url, host, server_url
    )
    .into())
}
