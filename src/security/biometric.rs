use crate::error::{MavltBackupError, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::{Arc, Mutex};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BiometricAvailability {
    AvailableTouchId,
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BiometricError {
    Unavailable(String),
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for BiometricError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "Touch ID unavailable: {m}"),
            Self::Cancelled => write!(f, "Touch ID verification was cancelled"),
            Self::Failed(m) => write!(f, "Touch ID verification failed: {m}"),
        }
    }
}

/// Canonical domain-separated payload signed by the hardware/Keychain biometric key.
/// Binds every biometric verification strictly to one single-use challenge, exact Origin,
/// target page_id, and purpose (login vs step-up).
pub fn build_biometric_signing_payload(
    purpose: &str,
    origin: &str,
    page_id: &str,
    challenge_b64: &str,
) -> Vec<u8> {
    format!("mavltbackup-touchid-v1\n{purpose}\n{origin}\n{page_id}\n{challenge_b64}").into_bytes()
}

/// Abstraction over platform biometric verification (strict macOS Touch ID in production;
/// deterministic mock provider for automated tests without OS prompts).
pub trait BiometricProvider: Send + Sync {
    fn availability(&self) -> BiometricAvailability;
    fn is_simulated(&self) -> bool {
        false
    }
    /// Enrolls a fresh biometry-gated signing key and returns base64 public key material.
    fn enroll(&self, key_tag: &str) -> std::result::Result<String, BiometricError>;
    /// Authenticates interactively using a fresh context and signs `payload`, returning base64 signature.
    fn authenticate_and_sign(
        &self,
        key_tag: &str,
        reason: &str,
        payload: &[u8],
    ) -> std::result::Result<String, BiometricError>;
    /// Verifies `signature_b64` over `payload` using `pubkey_b64`.
    fn verify_signature(
        &self,
        pubkey_b64: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<(), BiometricError>;
    /// Deletes the enrolled key from OS protected storage.
    fn revoke(&self, key_tag: &str) -> Result<()>;
}

/// Production native provider: macOS LocalAuthentication + Keychain EC P-256 Touch ID;
/// unavailable on Linux/Windows (strict password-only mode).
pub struct NativeBiometricProvider;

impl NativeBiometricProvider {
    pub fn shared() -> Arc<dyn BiometricProvider> {
        Arc::new(Self)
    }
}

#[cfg(target_os = "macos")]
mod macos_ffi {
    use std::ffi::CString;

    extern "C" {
        pub fn mavlt_touchid_is_available(err_buf: *mut std::ffi::c_char, err_cap: usize) -> i32;
        pub fn mavlt_touchid_delete_key(
            tag_cstr: *const std::ffi::c_char,
            err_buf: *mut std::ffi::c_char,
            err_cap: usize,
        ) -> i32;
        pub fn mavlt_touchid_enroll_key(
            tag_cstr: *const std::ffi::c_char,
            pubkey_out: *mut u8,
            pubkey_cap: usize,
            pubkey_len_out: *mut usize,
            err_buf: *mut std::ffi::c_char,
            err_cap: usize,
        ) -> i32;
        pub fn mavlt_touchid_authenticate_and_sign(
            tag_cstr: *const std::ffi::c_char,
            reason_cstr: *const std::ffi::c_char,
            payload: *const u8,
            payload_len: usize,
            sig_out: *mut u8,
            sig_cap: usize,
            sig_len_out: *mut usize,
            err_buf: *mut std::ffi::c_char,
            err_cap: usize,
        ) -> i32;
        pub fn mavlt_touchid_verify_signature(
            pubkey: *const u8,
            pubkey_len: usize,
            payload: *const u8,
            payload_len: usize,
            sig: *const u8,
            sig_len: usize,
            err_buf: *mut std::ffi::c_char,
            err_cap: usize,
        ) -> i32;
    }

    pub fn cstr(s: &str) -> CString {
        CString::new(s.replace('\0', "")).unwrap_or_else(|_| CString::new("mavlt").unwrap())
    }

    pub fn read_err(buf: &[std::ffi::c_char]) -> String {
        // SAFETY: buffer is NUL-terminated by strlcpy in Objective-C bridge
        unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }
}

impl BiometricProvider for NativeBiometricProvider {
    fn availability(&self) -> BiometricAvailability {
        #[cfg(target_os = "macos")]
        {
            let mut err_buf = [0 as std::ffi::c_char; 256];
            // SAFETY: valid buffer & length passed to C bridge
            let rc = unsafe { macos_ffi::mavlt_touchid_is_available(err_buf.as_mut_ptr(), err_buf.len()) };
            if rc == 0 {
                BiometricAvailability::AvailableTouchId
            } else {
                BiometricAvailability::Unavailable(macos_ffi::read_err(&err_buf))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            BiometricAvailability::Unavailable(
                "Touch ID is only supported natively on macOS".into(),
            )
        }
    }

    fn enroll(&self, key_tag: &str) -> std::result::Result<String, BiometricError> {
        #[cfg(target_os = "macos")]
        {
            let tag = macos_ffi::cstr(key_tag);
            let mut pubkey = [0u8; 256];
            let mut pubkey_len: usize = 0;
            let mut err_buf = [0 as std::ffi::c_char; 256];
            // SAFETY: valid pointers and sizes passed to Objective-C bridge
            let rc = unsafe {
                macos_ffi::mavlt_touchid_enroll_key(
                    tag.as_ptr(),
                    pubkey.as_mut_ptr(),
                    pubkey.len(),
                    &mut pubkey_len,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            match rc {
                0 => Ok(B64.encode(&pubkey[..pubkey_len])),
                1 => Err(BiometricError::Unavailable(macos_ffi::read_err(&err_buf))),
                2 => Err(BiometricError::Cancelled),
                _ => Err(BiometricError::Failed(macos_ffi::read_err(&err_buf))),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = key_tag;
            Err(BiometricError::Unavailable(
                "Touch ID enrollment is only supported on macOS".into(),
            ))
        }
    }

    fn authenticate_and_sign(
        &self,
        key_tag: &str,
        reason: &str,
        payload: &[u8],
    ) -> std::result::Result<String, BiometricError> {
        #[cfg(target_os = "macos")]
        {
            let tag = macos_ffi::cstr(key_tag);
            let reason_c = macos_ffi::cstr(reason);
            let mut sig = [0u8; 256];
            let mut sig_len: usize = 0;
            let mut err_buf = [0 as std::ffi::c_char; 256];
            // SAFETY: valid pointers and sizes passed to Objective-C bridge
            let rc = unsafe {
                macos_ffi::mavlt_touchid_authenticate_and_sign(
                    tag.as_ptr(),
                    reason_c.as_ptr(),
                    payload.as_ptr(),
                    payload.len(),
                    sig.as_mut_ptr(),
                    sig.len(),
                    &mut sig_len,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            match rc {
                0 => Ok(B64.encode(&sig[..sig_len])),
                1 => Err(BiometricError::Unavailable(macos_ffi::read_err(&err_buf))),
                2 => Err(BiometricError::Cancelled),
                _ => Err(BiometricError::Failed(macos_ffi::read_err(&err_buf))),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (key_tag, reason, payload);
            Err(BiometricError::Unavailable(
                "Touch ID is only supported on macOS".into(),
            ))
        }
    }

    fn verify_signature(
        &self,
        pubkey_b64: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<(), BiometricError> {
        #[cfg(target_os = "macos")]
        {
            let pubkey = B64
                .decode(pubkey_b64.trim())
                .map_err(|_| BiometricError::Failed("invalid stored biometric public key".into()))?;
            let sig = B64
                .decode(signature_b64.trim())
                .map_err(|_| BiometricError::Failed("invalid biometric signature encoding".into()))?;
            let mut err_buf = [0 as std::ffi::c_char; 256];
            // SAFETY: valid byte slices and lengths passed to Objective-C bridge
            let rc = unsafe {
                macos_ffi::mavlt_touchid_verify_signature(
                    pubkey.as_ptr(),
                    pubkey.len(),
                    payload.as_ptr(),
                    payload.len(),
                    sig.as_ptr(),
                    sig.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(BiometricError::Failed(macos_ffi::read_err(&err_buf)))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (pubkey_b64, payload, signature_b64);
            Err(BiometricError::Unavailable(
                "Touch ID is only supported on macOS".into(),
            ))
        }
    }

    fn revoke(&self, key_tag: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let tag = macos_ffi::cstr(key_tag);
            let mut err_buf = [0 as std::ffi::c_char; 256];
            // SAFETY: valid C string and error buffer
            let rc = unsafe {
                macos_ffi::mavlt_touchid_delete_key(tag.as_ptr(), err_buf.as_mut_ptr(), err_buf.len())
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(MavltBackupError::Security(format!(
                    "failed removing Touch ID key from Keychain: {}",
                    macos_ffi::read_err(&err_buf)
                )))
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = key_tag;
            Ok(())
        }
    }
}

/// Deterministic mock biometric provider for automated tests ONLY (never wired in production binaries).
/// Explicitly marked `is_simulated() == true`; cannot replace on-device macOS Touch ID validation.
#[derive(Clone)]
pub struct SimulatedBiometricProvider {
    state: Arc<Mutex<SimulatedBiometricState>>,
}

#[derive(Clone)]
pub struct SimulatedBiometricState {
    pub available: bool,
    pub next_behavior: SimulatedBiometricBehavior,
    pub key_material: Vec<u8>,
    pub auth_calls: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SimulatedBiometricBehavior {
    Approve,
    Cancel,
    Fail,
}

impl SimulatedBiometricProvider {
    pub fn new(available: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(SimulatedBiometricState {
                available,
                next_behavior: SimulatedBiometricBehavior::Approve,
                key_material: b"simulated-biometric-test-key-32b!".to_vec(),
                auth_calls: 0,
            })),
        }
    }

    pub fn set_behavior(&self, b: SimulatedBiometricBehavior) {
        self.state.lock().unwrap().next_behavior = b;
    }

    pub fn set_available(&self, avail: bool) {
        self.state.lock().unwrap().available = avail;
    }

    pub fn auth_calls(&self) -> usize {
        self.state.lock().unwrap().auth_calls
    }
}

impl BiometricProvider for SimulatedBiometricProvider {
    fn availability(&self) -> BiometricAvailability {
        if self.state.lock().unwrap().available {
            BiometricAvailability::AvailableTouchId
        } else {
            BiometricAvailability::Unavailable("simulated unavailable".into())
        }
    }

    fn is_simulated(&self) -> bool {
        true
    }

    fn enroll(&self, _key_tag: &str) -> std::result::Result<String, BiometricError> {
        let st = self.state.lock().unwrap();
        if !st.available {
            return Err(BiometricError::Unavailable("simulated unavailable".into()));
        }
        Ok(B64.encode(&st.key_material))
    }

    fn authenticate_and_sign(
        &self,
        _key_tag: &str,
        _reason: &str,
        payload: &[u8],
    ) -> std::result::Result<String, BiometricError> {
        let mut st = self.state.lock().unwrap();
        st.auth_calls += 1;
        if !st.available {
            return Err(BiometricError::Unavailable("simulated unavailable".into()));
        }
        match st.next_behavior {
            SimulatedBiometricBehavior::Cancel => Err(BiometricError::Cancelled),
            SimulatedBiometricBehavior::Fail => {
                Err(BiometricError::Failed("simulated biometric mismatch".into()))
            }
            SimulatedBiometricBehavior::Approve => {
                let mut mac = HmacSha256::new_from_slice(&st.key_material)
                    .map_err(|e| BiometricError::Failed(e.to_string()))?;
                mac.update(payload);
                Ok(B64.encode(mac.finalize().into_bytes()))
            }
        }
    }

    fn verify_signature(
        &self,
        pubkey_b64: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<(), BiometricError> {
        let key = B64
            .decode(pubkey_b64.trim())
            .map_err(|_| BiometricError::Failed("invalid key".into()))?;
        let sig = B64
            .decode(signature_b64.trim())
            .map_err(|_| BiometricError::Failed("invalid sig".into()))?;
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|e| BiometricError::Failed(e.to_string()))?;
        mac.update(payload);
        mac.verify_slice(&sig)
            .map_err(|_| BiometricError::Failed("signature mismatch".into()))
    }

    fn revoke(&self, _key_tag: &str) -> Result<()> {
        Ok(())
    }
}
