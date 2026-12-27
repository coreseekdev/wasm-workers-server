use crate::header_string;
use wasm_workers_rs::web::Request;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmulateProfile {
    S3,
    Oss,
}

impl EmulateProfile {
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "s3" | "aws" | "aws-s3" => Some(Self::S3),
            "oss" | "aliyun" | "aliyun-oss" => Some(Self::Oss),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FeatureFlags {
    pub profile: EmulateProfile,
    pub put_if_headers: bool,
    pub forbid_overwrite_oss: bool,
    pub multi_range: bool,
    pub multi_range_header_gate: bool,
    pub unsatisfiable_range_416: bool,
    pub conditional_oss_combine: bool,
    pub response_overrides_200_only: bool,
    pub crc64ecma_header: bool,
    pub oss_vendor_headers: bool,
    pub oss_v1_auth: bool,
    pub oss_copy_headers: bool,
}

impl FeatureFlags {
    pub const FLAG_KEYS: [&'static str; 11] = [
        "put_if_headers",
        "forbid_overwrite_oss",
        "multi_range",
        "multi_range_header_gate",
        "unsatisfiable_range_416",
        "conditional_oss_combine",
        "response_overrides_200_only",
        "crc64ecma_header",
        "oss_vendor_headers",
        "oss_v1_auth",
        "oss_copy_headers",
    ];

    pub fn for_profile(profile: EmulateProfile) -> Self {
        match profile {
            EmulateProfile::S3 => Self {
                profile,
                put_if_headers: true,
                forbid_overwrite_oss: false,
                multi_range: false,
                multi_range_header_gate: false,
                unsatisfiable_range_416: true,
                conditional_oss_combine: false,
                response_overrides_200_only: false,
                crc64ecma_header: false,
                oss_vendor_headers: false,
                oss_v1_auth: false,
                oss_copy_headers: false,
            },
            EmulateProfile::Oss => Self {
                profile,
                put_if_headers: false,
                forbid_overwrite_oss: true,
                multi_range: true,
                multi_range_header_gate: true,
                unsatisfiable_range_416: false,
                conditional_oss_combine: true,
                response_overrides_200_only: true,
                crc64ecma_header: true,
                oss_vendor_headers: true,
                oss_v1_auth: true,
                oss_copy_headers: true,
            },
        }
    }

    pub fn from_env() -> Self {
        let profile = std::env::var("S3_EMULATE_PROFILE")
            .ok()
            .and_then(|s| EmulateProfile::from_name(&s))
            .unwrap_or(EmulateProfile::S3);
        let mut f = Self::for_profile(profile);
        for key in Self::FLAG_KEYS {
            let env_key = format!("S3_FEAT_{}", key.to_ascii_uppercase());
            if let Some(v) = std::env::var(&env_key)
                .ok()
                .and_then(|s| parse_bool_str(&s))
            {
                f.set_flag(key, v);
            }
        }
        f
    }

    pub fn get_flag(&self, key: &str) -> Option<bool> {
        Some(match key {
            "put_if_headers" => self.put_if_headers,
            "forbid_overwrite_oss" => self.forbid_overwrite_oss,
            "multi_range" => self.multi_range,
            "multi_range_header_gate" => self.multi_range_header_gate,
            "unsatisfiable_range_416" => self.unsatisfiable_range_416,
            "conditional_oss_combine" => self.conditional_oss_combine,
            "response_overrides_200_only" => self.response_overrides_200_only,
            "crc64ecma_header" => self.crc64ecma_header,
            "oss_vendor_headers" => self.oss_vendor_headers,
            "oss_v1_auth" => self.oss_v1_auth,
            "oss_copy_headers" => self.oss_copy_headers,
            _ => return None,
        })
    }

    pub fn set_flag(&mut self, key: &str, val: bool) -> bool {
        match key {
            "put_if_headers" => self.put_if_headers = val,
            "forbid_overwrite_oss" => self.forbid_overwrite_oss = val,
            "multi_range" => self.multi_range = val,
            "multi_range_header_gate" => self.multi_range_header_gate = val,
            "unsatisfiable_range_416" => self.unsatisfiable_range_416 = val,
            "conditional_oss_combine" => self.conditional_oss_combine = val,
            "response_overrides_200_only" => self.response_overrides_200_only = val,
            "crc64ecma_header" => self.crc64ecma_header = val,
            "oss_vendor_headers" => self.oss_vendor_headers = val,
            "oss_v1_auth" => self.oss_v1_auth = val,
            "oss_copy_headers" => self.oss_copy_headers = val,
            _ => return false,
        }
        true
    }
}

fn parse_bool_str(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(crate) fn features_for_request(
    base: &FeatureFlags,
    req: &Request,
    allow_header_switch: bool,
) -> FeatureFlags {
    let mut out = base.clone();
    if !allow_header_switch {
        return out;
    }
    if let Some(p) = header_string(req, "x-wws-emulate-profile")
        .as_deref()
        .and_then(EmulateProfile::from_name)
    {
        out = FeatureFlags::for_profile(p);
    }
    for key in FeatureFlags::FLAG_KEYS {
        let hname = format!("x-wws-feat-{}", key.replace('_', "-"));
        if let Some(v) = header_string(req, &hname)
            .as_deref()
            .and_then(parse_bool_str)
        {
            out.set_flag(key, v);
        }
    }
    out
}
