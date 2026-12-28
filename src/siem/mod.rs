// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! SIEM Integration Module
//!
//! This module provides enterprise SIEM integration capabilities including:
//!
//! - **Syslog Forwarding**: RFC 5424 compliant syslog client
//! - **CEF Format**: Common Event Format for ArcSight
//! - **LEEF Format**: Log Event Extended Format for IBM QRadar
//! - **Structured Logging**: SIEM-optimized event formats
//!
//! # Features
//!
//! Enable SIEM support in your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! usg-est-client = { version = "1.0", features = ["siem"] }
//! ```
//!
//! # Example Usage
//!
//! ## Syslog Forwarding
//!
//! ```no_run,ignore
//! use usg_est_client::siem::syslog::{SyslogClient, SyslogConfig, Severity, Facility};
//!
//! let config = SyslogConfig {
//!     server: "syslog.example.mil:514".to_string(),
//!     use_tls: false,
//!     facility: Facility::Local0,
//!     app_name: "est-client".to_string(),
//!     hostname: None,
//! };
//!
//! let client = SyslogClient::new(config)?;
//!
//! let message = client.message_builder(Severity::Informational)
//!     .with_msg_id("CERT-2002")
//!     .with_message("Certificate enrolled successfully");
//!
//! client.send(&message)?;
//! ```
//!
//! ## CEF Format (ArcSight)
//!
//! ```no_run,ignore
//! use usg_est_client::siem::cef::{CefEvent, CefSeverity, extensions};
//!
//! let event = CefEvent::new("CERT-2002", "Certificate Enrolled")
//!     .with_severity(CefSeverity::Low)
//!     .with_extension(extensions::SHOST, "workstation01.example.mil")
//!     .with_extension(extensions::CERT_SUBJECT, "CN=WORKSTATION01");
//!
//! println!("{}", event.to_cef());
//! ```
//!
//! ## LEEF Format (QRadar)
//!
//! ```no_run,ignore
//! use usg_est_client::siem::leef::{LeefEvent, attributes};
//!
//! let event = LeefEvent::new("CERT-2002")
//!     .with_attribute(attributes::EVENT_NAME, "Certificate Enrolled")
//!     .with_attribute(attributes::SRC_HOST, "workstation01.example.mil")
//!     .with_attribute(attributes::CERT_SUBJECT, "CN=WORKSTATION01");
//!
//! println!("{}", event.to_leef());
//! ```
//!
//! # SIEM Platform Integration
//!
//! ## Splunk
//!
//! Configure Splunk to ingest EST Client logs:
//!
//! ```ini
//! [source::/var/log/est-client/*.log]
//! sourcetype = est:client:json
//! index = security
//! ```
//!
//! ## ELK Stack (Elasticsearch, Logstash, Kibana)
//!
//! Logstash configuration:
//!
//! ```text
//! input {
//!   file {
//!     path => "/var/log/est-client/*.log"
//!     codec => "json"
//!     type => "est-client"
//!   }
//! }
//!
//! filter {
//!   if [type] == "est-client" {
//!     mutate {
//!       add_field => { "[@metadata][index]" => "est-client-%{+YYYY.MM.dd}" }
//!     }
//!   }
//! }
//!
//! output {
//!   elasticsearch {
//!     hosts => ["localhost:9200"]
//!     index => "%{[@metadata][index]}"
//!   }
//! }
//! ```
//!
//! ## ArcSight ESM
//!
//! Use CEF format with syslog forwarding:
//!
//! ```toml
//! [siem]
//! enabled = true
//! format = "cef"
//! syslog_server = "arcsight.example.mil:514"
//! ```
//!
//! ## IBM QRadar
//!
//! Use LEEF format with syslog forwarding:
//!
//! ```toml
//! [siem]
//! enabled = true
//! format = "leef"
//! syslog_server = "qradar.example.mil:514"
//! ```
//!
//! # Security Considerations
//!
//! - **TLS Transport**: Use TLS for syslog when transmitting over untrusted networks
//! - **Authentication**: Configure SIEM to authenticate log sources
//! - **Rate Limiting**: Implement rate limiting to prevent log flooding
//! - **Log Integrity**: Consider signing or encrypting logs for non-repudiation
//!
//! # NIST 800-53 Controls
//!
//! - **AU-6**: Audit Review, Analysis, and Reporting
//!   - Real-time audit event forwarding to enterprise SIEM platforms
//!   - Structured event formats (CEF, LEEF, RFC 5424 syslog)
//!   - Facilitates automated audit analysis and correlation
//! - **AU-9**: Protection of Audit Information
//!   - TLS encryption for audit data in transit
//!   - Secure authentication to SIEM endpoints
//!   - Protection against unauthorized modification during transmission
//! - **AU-12**: Audit Generation
//!   - Automatic generation of audit events for all security-relevant actions
//!   - Standardized event formats for cross-platform compatibility
//! - **SI-4**: Information System Monitoring
//!   - Integration with enterprise monitoring infrastructure
//!   - Real-time security event visibility
//!   - Support for automated alerting and response
//!
//! # STIG Compliance
//!
//! - **APSC-DV-000050**: Application must produce audit records
//! - **APSC-DV-002520**: Application must protect audit information from modification

use std::time::{SystemTime, UNIX_EPOCH};

pub mod cef;
pub mod leef;
pub mod syslog;

// Re-export commonly used types
pub use cef::{CefEvent, CefSeverity};
pub use leef::{LeefEvent, LeefSeverity};
pub use syslog::{Facility, Severity, SyslogClient, SyslogConfig, SyslogMessage};

/// Format `instant` in UTC, with a precision given by `format`.
///
/// Returns `None` if the instant cannot be represented (outside the years -9999
/// to 9999), so that a wrong system clock never stops the application.
fn format_utc(
    instant: SystemTime,
    format: &(impl time::formatting::Formattable + ?Sized),
) -> Option<String> {
    let nanos = match instant.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).ok()?,
        Err(before) => i128::try_from(before.duration().as_nanos())
            .ok()?
            .checked_neg()?,
    };
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()?
        .format(format)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Seconds and nanoseconds since the epoch with the syslog and LEEF timestamps.
    /// The expected text was made by chrono 0.4, which this crate used before.
    const TIMESTAMPS: [(u64, u32, &str, &str); 6] = [
        (0, 0, "1970-01-01T00:00:00.000Z", "1970-01-01 00:00:00.000"),
        (
            951_782_399,
            999_999_999,
            "2000-02-28T23:59:59.999Z",
            "2000-02-28 23:59:59.999",
        ),
        (
            1_709_164_800,
            1_000_000,
            "2024-02-29T00:00:00.001Z",
            "2024-02-29 00:00:00.001",
        ),
        (
            1_767_225_599,
            999_999,
            "2025-12-31T23:59:59.000Z",
            "2025-12-31 23:59:59.000",
        ),
        (
            1_798_410_896,
            70_500_000,
            "2026-12-27T22:34:56.070Z",
            "2026-12-27 22:34:56.070",
        ),
        (
            253_402_300_799,
            999_999_999,
            "9999-12-31T23:59:59.999Z",
            "9999-12-31 23:59:59.999",
        ),
    ];

    #[test]
    fn timestamps_are_byte_equal_to_chrono() {
        for (secs, nanos, syslog, leef) in TIMESTAMPS {
            let instant = UNIX_EPOCH + Duration::new(secs, nanos);
            assert_eq!(syslog::format_rfc3339_timestamp(instant), syslog);
            assert_eq!(leef::format_dev_time(instant).as_deref(), Some(leef));
        }

        let before_epoch = UNIX_EPOCH - Duration::new(1, 500_000);
        assert_eq!(
            syslog::format_rfc3339_timestamp(before_epoch),
            "1969-12-31T23:59:58.999Z"
        );
    }

    #[test]
    fn unrepresentable_instant_does_not_panic() {
        // One second after the year 9999.
        let instant = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        assert_eq!(syslog::format_rfc3339_timestamp(instant), "-");
        assert_eq!(leef::format_dev_time(instant), None);
    }
}
