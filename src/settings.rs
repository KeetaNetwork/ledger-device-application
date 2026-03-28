//! Application settings stored in NVM (Non-Volatile Memory).
//!
//! Settings persist across app restarts and include:
//! - Blind signing toggle (index 0)

use ledger_device_sdk::nvm::{AtomicStorage, SingleStorage};
use ledger_device_sdk::NVMData;

/// Size of the settings array (matches SDK's SETTINGS_SIZE)
pub const SETTINGS_SIZE: usize = 10;

/// Index of the blind signing setting in the settings array
pub const SETTING_BLIND_SIGNING: usize = 0;

/// NVM storage for settings - persists across app restarts
#[link_section = ".nvm_data"]
static mut SETTINGS_DATA: NVMData<AtomicStorage<[u8; SETTINGS_SIZE]>> =
    NVMData::new(AtomicStorage::new(&[0u8; SETTINGS_SIZE]));

/// Settings accessor struct
#[derive(Clone, Copy)]
pub struct Settings;

impl Default for Settings {
    fn default() -> Self {
        Settings
    }
}

impl Settings {
    /// Get mutable reference to the settings storage (for NbglHomeAndSettings)
    #[inline(never)]
    pub fn get_mut(&mut self) -> &mut AtomicStorage<[u8; SETTINGS_SIZE]> {
        let data = &raw mut SETTINGS_DATA;
        unsafe { (*data).get_mut() }
    }

    /// Check if blind signing is enabled
    #[inline(never)]
    pub fn is_blind_signing_enabled(&self) -> bool {
        let data = &raw const SETTINGS_DATA;
        let storage = unsafe { (*data).get_ref() };
        let settings = storage.get_ref();
        // ON_STATE = 1, OFF_STATE = 0
        settings[SETTING_BLIND_SIGNING] != 0
    }
}

/// Global settings instance
static mut SETTINGS: Settings = Settings;

/// Get the global settings instance
pub fn get_settings() -> &'static mut Settings {
    unsafe { &mut *(&raw mut SETTINGS) }
}

/// Check if blind signing is enabled (convenience function)
pub fn is_blind_signing_enabled() -> bool {
    unsafe { (*(&raw const SETTINGS)).is_blind_signing_enabled() }
}
