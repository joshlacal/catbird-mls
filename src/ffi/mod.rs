//! UniFFI bindings for [`crate::client::CatbirdMlsClient`] and [`crate::push::process_push_notification`] (`Spec §6.3`).

pub mod callbacks;
#[cfg(feature = "labyrinth")]
pub mod circle_roster_ffi;
#[cfg(feature = "labyrinth")]
pub mod circle_story_ffi;
#[cfg(feature = "labyrinth")]
pub mod circles_ffi;
pub mod uniffi_exports;
pub mod workspaces_ffi;

pub use crate::error::{
    ConversationSyncFailureItem, MlsFfiError, PlatformCallbackError, SyncFailureCode,
};
#[cfg(feature = "labyrinth")]
pub use circle_roster_ffi::{
    CircleApproval, CircleConfirmationReason, CircleRecipientCheck, CircleRoster,
    CircleRosterConfirmRequest, CircleRosterMember,
};
#[cfg(feature = "labyrinth")]
pub use circle_story_ffi::{
    CircleStoryOpenRequest, CircleStoryPicture, CircleStorySealRequest, CircleStorySealResult,
};
#[cfg(feature = "labyrinth")]
pub use circles_ffi::{
    CircleFfiError, CircleKeyWrapRequest, CircleKeyWrapResult, CirclePostOpenRequest,
    CirclePostSealRequest, CircleUnapprovedAccount,
};
pub use uniffi_exports::*;
pub use workspaces_ffi::*;
