//! Enterprise System Mapper

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseMap {
    pub domain_present: bool,
    pub cloud_provider: CloudProvider,
    pub container_orchestration: bool,
    pub network_infra: NetworkInfra,
    pub security_controls: SecurityControls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudProvider { Aws, Azure, Gcp, OnPrem, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfra {
    pub proxy_enabled: bool,
    pub tls_inspection: bool,
    pub dns_monitoring: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityControls {
    pub edr_present: bool,
    pub xdr: bool,
    pub ndr: bool,
    pub siem: bool,
}

pub struct EnterpriseMapper;

impl EnterpriseMapper {
    pub fn new() -> Self { Self }

    pub fn map_environment(&self, env: &EnvironmentFeatures) -> EnterpriseMap {
        EnterpriseMap {
            domain_present: env.os_type == 0 || env.os_type == 3,
            cloud_provider: if env.hypervisor_bit == 1 { CloudProvider::Aws } else { CloudProvider::OnPrem },
            container_orchestration: false,
            network_infra: NetworkInfra {
                proxy_enabled: env.proxy_detected == 1,
                tls_inspection: env.tls_inspection == 1,
                dns_monitoring: env.sysmon_active == 1,
            },
            security_controls: SecurityControls {
                edr_present: env.edr_vendor != 0,
                xdr: env.edr_vendor != 0,
                ndr: env.sysmon_active == 1,
                siem: false,
            },
        }
    }
}

impl Default for EnterpriseMapper {
    fn default() -> Self { Self::new() }
}