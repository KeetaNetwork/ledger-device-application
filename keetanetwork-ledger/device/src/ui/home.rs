//! Home screen display

use crate::settings::AppSettings;

#[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
use ledger_device_sdk::ui::bitmaps::{CERTIFICATE, Glyph};
#[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
use ledger_device_sdk::ui::gadgets::{Page, MultiPageMenu};

/// Display the application home screen
pub fn show_home(_settings: &AppSettings) {
    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    {
        // Nano devices: Show app name with icon
        use ledger_device_sdk::ui::gadgets::SingleMessage;

        let message = SingleMessage::new("Keeta Ready");
        message.show();
    }

    #[cfg(any(target_os = "stax", target_os = "flex"))]
    {
        // Stax/Flex: Show home screen with touch UI
        use ledger_device_sdk::nbgl::{NbglHome, NbglHomeAction};

        NbglHome::new()
            .app_name("Keeta")
            .info_button("About", show_about_screen)
            .show();
    }
}

#[cfg(any(target_os = "stax", target_os = "flex"))]
fn show_about_screen() {
    use ledger_device_sdk::nbgl::NbglGenericReview;

    NbglGenericReview::new()
        .add_content("Version", "0.1.0")
        .add_content("Developer", "Keeta Network")
        .show();
}
