//! Domain types, sacrificial canary ramp builder, process suspension/resume/kill control,
//! Windows ETW kernel file tripwire monitor, and Windows Service lifecycle management.

mod etw_monitor;
mod incident_record;
mod process_control;
mod protected_root_path;
mod ramp_ensure_request;
mod response_action;
mod speedbump_config_v1;
mod speedbump_ramp_path;
mod speedbump_timestamp;
mod windows_service;

pub use etw_monitor::run_etw_monitor;
pub use incident_record::INCIDENT_STORE_V1;
pub use incident_record::IncidentRecord;
pub use incident_record::IncidentStatus;
pub use incident_record::IncidentStoreV1;
pub use process_control::ProcessDetails;
pub use process_control::collect_process_tree;
pub use process_control::inspect_process;
pub use process_control::resume_process_tree;
pub use process_control::suspend_process_tree;
pub use process_control::terminate_process_tree;
pub use protected_root_path::ProtectedRootPath;
pub use ramp_ensure_request::RampEnsureReport;
pub use ramp_ensure_request::RampEnsureRequest;
pub use ramp_ensure_request::RampIntegrityReport;
pub use response_action::ResponseAction;
pub use speedbump_config_v1::DEFAULT_FILE_COUNT;
pub use speedbump_config_v1::DEFAULT_RAMP_NAME;
pub use speedbump_config_v1::DEFAULT_SERVICE_NAME;
pub use speedbump_config_v1::SPEEDBUMP_CONFIG_V1;
pub use speedbump_config_v1::SpeedbumpConfigV1;
pub use speedbump_ramp_path::SpeedbumpRampPath;
pub use speedbump_timestamp::SpeedbumpTimestamp;
pub use windows_service::ServiceOperationReport;
pub use windows_service::WindowsServiceStatus;
pub use windows_service::install_service;
pub use windows_service::is_elevated;
pub use windows_service::query_service_status;
pub use windows_service::relaunch_elevated_if_needed;
pub use windows_service::run_as_windows_service;
pub use windows_service::start_service;
pub use windows_service::stop_service;
pub use windows_service::uninstall_service;
pub use windows_service::upgrade_service;
