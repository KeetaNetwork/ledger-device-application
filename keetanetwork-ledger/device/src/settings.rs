//! Application settings management
//!
//! Handles persistent settings stored in NVRAM.

use ledger_device_sdk::nvm::*;

/// Application settings stored in non-volatile memory
#[derive(Debug, Clone, Copy)]
pub struct AppSettings {
    /// Whether blind signing is enabled (disabled by default for security)
    pub blind_signing_enabled: bool,

    /// Whether to show extra debug information
    pub debug_mode: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        AppSettings {
            blind_signing_enabled: false,
            debug_mode: false,
        }
    }
}

impl AppSettings {
    /// Load settings from non-volatile memory
    pub fn load() -> Self {
        // TODO: Implement NVM read when available
        // For now, return defaults
        Self::default()
    }

    /// Save settings to non-volatile memory
    pub fn save(&self) {
        // TODO: Implement NVM write when available
    }

    /// Convert settings to a single byte for transmission
    pub fn to_byte(&self) -> u8 {
        let mut byte = 0u8;
        if self.blind_signing_enabled {
            byte |= 0x01;
        }
        if self.debug_mode {
            byte |= 0x02;
        }
        byte
    }

    /// Create settings from a byte
    #[allow(dead_code)]
    pub fn from_byte(byte: u8) -> Self {
        AppSettings {
            blind_signing_enabled: (byte & 0x01) != 0,
            debug_mode: (byte & 0x02) != 0,
        }
    }

    /// Toggle blind signing setting
    pub fn toggle_blind_signing(&mut self) {
        self.blind_signing_enabled = !self.blind_signing_enabled;
        self.save();
    }

    /// Toggle debug mode
    #[allow(dead_code)]
    pub fn toggle_debug_mode(&mut self) {
        self.debug_mode = !self.debug_mode;
        self.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_settings_byte_conversion() {
        let settings = AppSettings {
            blind_signing_enabled: true,
            debug_mode: true,
        };

        let byte = settings.to_byte();
        assert_eq!(byte, 0x03);

        let restored = AppSettings::from_byte(byte);
        assert!(restored.blind_signing_enabled);
        assert!(restored.debug_mode);
    }

    #[test]
    fn test_default_settings() {
        let settings = AppSettings::default();
        assert!(!settings.blind_signing_enabled);
        assert!(!settings.debug_mode);
    }
}
