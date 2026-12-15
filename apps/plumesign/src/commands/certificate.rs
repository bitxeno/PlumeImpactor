use std::io::Write;
use std::path::PathBuf;

use crate::get_data_path;
use anyhow::Result;
use clap::{Args, Subcommand};
use plume_core::CertificateIdentity;

use crate::commands::account::{get_authenticated_account, teams};

#[derive(Debug, Args)]
#[command(arg_required_else_help = true)]
pub struct CertificateArgs {
    #[command(subcommand)]
    pub command: CertificateCommands,
}

#[derive(Debug, Subcommand)]
#[command(arg_required_else_help = true)]
pub enum CertificateCommands {
    /// List certificates for a team
    List(ListArgs),
    /// Revoke a certificate by serial number
    Revoke(RevokeArgs),
    /// Export the active certificate as a P12 file
    Export(ExportArgs),
    /// Import a certificate from a P12 file and restore key.pem
    Import(ImportArgs),
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Email of the account to use (if team_id not provided)
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,
    /// Team ID mapping to the certificate (required if offline)
    #[arg(short = 't', long = "team", value_name = "TEAM_ID")]
    pub team_id: Option<String>,
    /// Password for the P12 file (will prompt from stdin if not provided)
    #[arg(short = 'p', long = "password", value_name = "PASSWORD")]
    pub password: Option<String>,
    /// Input path for the P12 file
    #[arg(short = 'i', long = "input", value_name = "PATH", required = true)]
    pub input: PathBuf,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Email of the account to use
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,
    /// Team ID containing the certificate
    #[arg(short = 't', long = "team", value_name = "TEAM_ID")]
    pub team_id: Option<String>,
    /// Password for the P12 file (will prompt from stdin if not provided)
    #[arg(short = 'p', long = "password", value_name = "PASSWORD")]
    pub password: Option<String>,
    /// Output path for the P12 file
    #[arg(short = 'o', long = "output", value_name = "PATH", required = true)]
    pub output: PathBuf,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Email of the account to use
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,
    /// Team ID to list certificates for
    #[arg(short = 't', long = "team", value_name = "TEAM_ID")]
    pub team_id: Option<String>,
    /// Filter by certificate type (development, distribution)
    #[arg(long = "type", value_name = "TYPE")]
    pub cert_type: Option<String>,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// Email of the account to use
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,
    /// Team ID containing the certificate (will prompt if not provided)
    #[arg(short = 't', long = "team", value_name = "TEAM_ID")]
    pub team_id: Option<String>,
    /// Serial number of the certificate to revoke
    #[arg(
        short = 's',
        long = "serial-number",
        value_name = "SERIAL",
        required = true
    )]
    pub serial_number: String,
}

pub async fn execute(args: CertificateArgs) -> Result<()> {
    match args.command {
        CertificateCommands::List(list_args) => list(list_args).await,
        CertificateCommands::Revoke(revoke_args) => revoke(revoke_args).await,
        CertificateCommands::Export(export_args) => export(export_args).await,
        CertificateCommands::Import(import_args) => import(import_args).await,
    }
}

/// Returns the password from `-p` when given, otherwise reads the first line
/// from stdin (the same fallback `account login` uses, so callers such as
/// atvloadly can pipe the password instead of exposing it in argv).
///
/// Called before any other stdin consumer runs. An empty line is a valid
/// empty password; immediate EOF with no input at all is an error.
fn resolve_password(password: Option<String>) -> Result<String> {
    if let Some(password) = password {
        return Ok(password);
    }

    print!("Enter P12 password: ");
    std::io::stdout().flush()?;

    let mut input = String::new();
    let read = std::io::stdin().read_line(&mut input)?;
    if read == 0 {
        return Err(anyhow::anyhow!(
            "no password provided: pass -p or pipe it via stdin"
        ));
    }

    Ok(input.trim().to_string())
}

async fn list(args: ListArgs) -> Result<()> {
    let session = get_authenticated_account(args.username).await?;

    let team_id = if args.team_id.is_none() {
        teams(&session).await?
    } else {
        args.team_id.unwrap()
    };

    let certificates = session.qh_list_certs(&team_id).await?.certificates;

    let inuse_cert =
        CertificateIdentity::find_active_certificate(get_data_path(), &team_id, &certificates)
            .await;

    log::info!("You have {} certificates registered.", certificates.len());
    log::info!("Currently registered certificates:");
    for cert in certificates.iter() {
        let inuse_flag = if let Some(ref active_cert) = inuse_cert {
            active_cert.serial_number.as_ref() == Some(&cert.serial_number)
        } else {
            false
        };

        let inuse_num: u8 = if inuse_flag { 1 } else { 0 };

        log::info!(
            " - `{}` with the serial number `{}`, status `{}`, inuse `{}`, expires `{:?}`, from the machine named `{}`.",
            cert.name,
            cert.serial_number,
            cert.status,
            inuse_num,
            cert.expiration_date,
            cert.machine_name.as_deref().unwrap_or("")
        );
    }

    Ok(())
}

async fn revoke(args: RevokeArgs) -> Result<()> {
    let session = get_authenticated_account(args.username).await?;

    let team_id = if args.team_id.is_none() {
        teams(&session).await?
    } else {
        args.team_id.unwrap()
    };

    // Ensure certificate with given serial number exists
    let certificates = session.qh_list_certs(&team_id).await?.certificates;

    let found = certificates
        .iter()
        .any(|c| c.serial_number == args.serial_number);

    if !found {
        return Err(anyhow::anyhow!("No matching certificate found"));
    }

    log::info!(
        "Revoking certificate with serial number: {}",
        args.serial_number
    );

    let resp = session
        .qh_revoke_cert(&team_id, &args.serial_number)
        .await?;

    if let Some(s) = resp.result_string {
        log::info!("Revoke response: {}", s);
    } else if let Some(u) = resp.user_string {
        log::info!("Revoke response: {}", u);
    } else {
        log::info!("Certificate revoke request completed (no message).");
    }

    Ok(())
}

async fn export(args: ExportArgs) -> Result<()> {
    // Resolve the password before touching the session so an interactive
    // team selection can never consume the first stdin line.
    let password = resolve_password(args.password)?;

    let session = get_authenticated_account(args.username).await?;

    let team_id = if args.team_id.is_none() {
        teams(&session).await?
    } else {
        args.team_id.unwrap()
    };

    let config_path = get_data_path();

    let p12_data =
        CertificateIdentity::export_pkcs12(&session, config_path, &team_id, &password).await?;

    std::fs::write(&args.output, p12_data)?;
    log::info!("Successfully exported P12 certificate to {:?}", args.output);

    Ok(())
}

async fn import(args: ImportArgs) -> Result<()> {
    // Resolve the password before touching the session so an interactive
    // team selection can never consume the first stdin line.
    let password = resolve_password(args.password)?;

    let session = get_authenticated_account(args.username).await?;

    let team_id = if args.team_id.is_none() {
        teams(&session).await?
    } else {
        args.team_id.unwrap()
    };

    let p12_data = std::fs::read(&args.input)?;
    let config_path = get_data_path();

    CertificateIdentity::import_pkcs12(&session, config_path, &team_id, &p12_data, &password)
        .await?;

    log::info!(
        "Successfully imported certificate key for team {} from {:?}",
        team_id,
        args.input
    );

    Ok(())
}
