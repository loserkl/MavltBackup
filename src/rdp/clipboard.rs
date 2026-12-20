//! Bidirectional UTF-8 <-> UTF-16LE clipboard backend for IronRDP (`CLIPRDR`) bridged to the browser.

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_core::{impl_as_any, IntoOwned as _};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Events emitted by the IronRDP clipboard backend toward the WebSocket session pump.
#[derive(Debug)]
pub enum WebClipEvent {
    /// Clipboard static virtual channel (`CLIPRDR`) completed initialization and is ready.
    Ready,
    /// Remote Windows host accepted (`true`) or rejected (`false`) our advertised `FormatList`.
    FormatListAck(bool),
    /// Need to run a `ClipboardMessage` through `CliprdrClient` and transmit over RDP.
    SendClipMsg(ClipboardMessage),
    /// Remote Windows host copied text that should be pushed to the browser UI.
    RemoteText(String),
}

/// Shared local clipboard text staged from the browser so Windows can fetch it on Ctrl+V.
#[derive(Debug, Default, Clone)]
pub struct LocalClipboardBuffer {
    text: Arc<Mutex<String>>,
}

impl LocalClipboardBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, value: String) {
        if let Ok(mut guard) = self.text.lock() {
            // Cap clipboard payload at 2 MiB to prevent accidental memory spikes.
            if value.len() > 2 * 1024 * 1024 {
                let mut end = 2 * 1024 * 1024;
                while end > 0 && !value.is_char_boundary(end) {
                    end -= 1;
                }
                *guard = value[..end].to_string();
            } else {
                *guard = value;
            }
        }
    }

    pub fn get(&self) -> String {
        self.text.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[derive(Debug)]
pub struct WebCliprdrBackend {
    tx: mpsc::UnboundedSender<WebClipEvent>,
    local_buf: LocalClipboardBuffer,
    pending_text_format: Option<ClipboardFormatId>,
}

impl_as_any!(WebCliprdrBackend);

impl WebCliprdrBackend {
    pub fn new(tx: mpsc::UnboundedSender<WebClipEvent>, local_buf: LocalClipboardBuffer) -> Self {
        Self {
            tx,
            local_buf,
            pending_text_format: None,
        }
    }

    fn emit(&self, ev: WebClipEvent) {
        let _ = self.tx.send(ev);
    }
}

fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    String::from_utf16_lossy(&u16s)
}

impl CliprdrBackend for WebCliprdrBackend {
    fn max_message_size(&self) -> Option<usize> {
        Some(4 * 1024 * 1024)
    }

    fn temporary_directory(&self) -> &str {
        ".mavltbackup-clip"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        self.emit(WebClipEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        // Advertise CF_UNICODETEXT + CF_TEXT if we already have text staged; otherwise empty list completes init.
        let formats = if self.local_buf.get().is_empty() {
            Vec::new()
        } else {
            vec![
                ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
            ]
        };
        self.emit(WebClipEvent::SendClipMsg(
            ClipboardMessage::SendInitiateCopy(formats),
        ));
    }

    fn on_format_list_response(&mut self, ok: bool) {
        self.emit(WebClipEvent::FormatListAck(ok));
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        _capabilities: ClipboardGeneralCapabilityFlags,
    ) {
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        // Prefer CF_UNICODETEXT, falling back to CF_TEXT.
        if let Some(fmt) = available_formats
            .iter()
            .find(|f| f.id == ClipboardFormatId::CF_UNICODETEXT)
            .or_else(|| {
                available_formats
                    .iter()
                    .find(|f| f.id == ClipboardFormatId::CF_TEXT)
            })
        {
            self.pending_text_format = Some(fmt.id);
            self.emit(WebClipEvent::SendClipMsg(
                ClipboardMessage::SendInitiatePaste(fmt.id),
            ));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let text = self.local_buf.get();
        let response = if request.format == ClipboardFormatId::CF_UNICODETEXT {
            // Convert bare LF to Windows CRLF for clean Notepad/Explorer/PowerShell pasting.
            let crlf = text.replace("\r\n", "\n").replace('\n', "\r\n");
            FormatDataResponse::new_unicode_string(&crlf).into_owned()
        } else if request.format == ClipboardFormatId::CF_TEXT {
            let mut bytes = text
                .replace("\r\n", "\n")
                .replace('\n', "\r\n")
                .into_bytes();
            bytes.push(0);
            OwnedFormatDataResponse::new_data(bytes)
        } else {
            OwnedFormatDataResponse::new_error()
        };
        self.emit(WebClipEvent::SendClipMsg(ClipboardMessage::SendFormatData(
            response,
        )));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let fmt = self
            .pending_text_format
            .take()
            .unwrap_or(ClipboardFormatId::CF_UNICODETEXT);
        let text = if fmt == ClipboardFormatId::CF_UNICODETEXT {
            decode_utf16le_nul(response.data())
        } else {
            let raw = response.data();
            let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..nul_pos]).into_owned()
        };
        if !text.is_empty() {
            self.emit(WebClipEvent::RemoteText(text));
        }
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        self.emit(WebClipEvent::SendClipMsg(
            ClipboardMessage::SendFileContentsResponse(FileContentsResponse::new_error(
                request.stream_id,
            )),
        ));
    }

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}
