//! Live Axum WebSocket <-> IronRDP `ActiveStage` session pump for in-browser Windows Remote Desktop.
//!
//! Binary Server->Browser frame format:
//! - `[0x01][x:u16 BE][y:u16 BE][w:u16 BE][h:u16 BE][raw RGBA bytes (w*h*4)]`
//! - `[0x02][x:u16 BE][y:u16 BE][w:u16 BE][h:u16 BE][zlib-compressed RGBA bytes]`
//!
//! Text JSON control frames handle metadata, resize, clipboard sync, mouse/keyboard/Unicode input,
//! special Windows key combos (Ctrl+Alt+Del, Win+R, Win+E, Alt+Tab, Ctrl+Shift+Esc), and errors.

use crate::rdp::clamp_desktop_size;
use crate::rdp::client::EstablishedRdp;
use crate::rdp::clipboard::WebClipEvent;
use axum::extract::ws::Message;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::Sequence as _;
use ironrdp_core::WriteBuf;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{
    Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode, WheelRotations,
};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{split_tokio_framed, unsplit_tokio_framed, FramedWrite as _};
use serde::Deserialize;
use std::io::Write as _;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const FRAME_RAW_RGBA: u8 = 0x01;
const FRAME_ZLIB_RGBA: u8 = 0x02;
/// Only pay zlib compression cost when the raw dirty rect exceeds 32 KiB.
const ZLIB_THRESHOLD_BYTES: usize = 32 * 1024;
/// Idle timeout for a completely silent WebSocket RDP session (30 minutes).
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientWsCmd {
    Hello {
        #[serde(default)]
        zlib: bool,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseDown {
        button: u8,
        x: u16,
        y: u16,
    },
    MouseUp {
        button: u8,
        x: u16,
        y: u16,
    },
    Wheel {
        #[serde(default)]
        dx: i16,
        #[serde(default)]
        dy: i16,
        x: u16,
        y: u16,
    },
    Key {
        down: bool,
        scancode: u8,
        #[serde(default)]
        extended: bool,
    },
    Unicode {
        text: String,
    },
    Combo {
        keys: String,
    },
    Clipboard {
        text: String,
    },
    ClipboardPaste {
        text: String,
    },
    Resize {
        width: u16,
        height: u16,
    },
    Refresh,
    ReleaseAll,
    Ping,
}

/// Extracts tightly packed RGBA pixels for `rect` from `image` and encodes into a binary WS frame.
fn encode_rect_frame(
    image: &DecodedImage,
    rect: &InclusiveRectangle,
    allow_zlib: bool,
) -> Option<Vec<u8>> {
    let img_w = image.width();
    let img_h = image.height();
    if img_w == 0 || img_h == 0 || rect.left >= img_w || rect.top >= img_h {
        return None;
    }
    let left = rect.left;
    let top = rect.top;
    let right = rect.right.min(img_w - 1);
    let bottom = rect.bottom.min(img_h - 1);
    if right < left || bottom < top {
        return None;
    }
    let w = right - left + 1;
    let h = bottom - top + 1;
    let bpp = image.bytes_per_pixel();
    if bpp != 4 {
        return None;
    }

    let stride = image.stride();
    let data = image.data();
    let row_bytes = usize::from(w) * 4;
    let raw_len = row_bytes.checked_mul(usize::from(h))?;

    let mut raw_rgba = Vec::with_capacity(raw_len);
    for row in usize::from(top)..=usize::from(bottom) {
        let start = row * stride + usize::from(left) * 4;
        let end = start + row_bytes;
        if end > data.len() {
            return None;
        }
        raw_rgba.extend_from_slice(&data[start..end]);
    }

    if allow_zlib && raw_rgba.len() >= ZLIB_THRESHOLD_BYTES {
        let mut encoder =
            ZlibEncoder::new(Vec::with_capacity(raw_rgba.len() / 3), Compression::fast());
        if encoder.write_all(&raw_rgba).is_ok() {
            if let Ok(compressed) = encoder.finish() {
                if compressed.len() + 16 < raw_rgba.len() {
                    let mut frame = Vec::with_capacity(9 + compressed.len());
                    frame.push(FRAME_ZLIB_RGBA);
                    frame.extend_from_slice(&left.to_be_bytes());
                    frame.extend_from_slice(&top.to_be_bytes());
                    frame.extend_from_slice(&w.to_be_bytes());
                    frame.extend_from_slice(&h.to_be_bytes());
                    frame.extend_from_slice(&compressed);
                    return Some(frame);
                }
            }
        }
    }

    let mut frame = Vec::with_capacity(9 + raw_rgba.len());
    frame.push(FRAME_RAW_RGBA);
    frame.extend_from_slice(&left.to_be_bytes());
    frame.extend_from_slice(&top.to_be_bytes());
    frame.extend_from_slice(&w.to_be_bytes());
    frame.extend_from_slice(&h.to_be_bytes());
    frame.extend_from_slice(&raw_rgba);
    Some(frame)
}

fn combo_operations(keys: &str) -> Vec<Operation> {
    // PS/2 Set-1 scancodes:
    // LCtrl=0x1D, LAlt=0x38, LShift=0x2A, Delete=0xE053, Tab=0x0F, Esc=0x01, LWin=0xE05B, R=0x13, E=0x12
    let sc = |ext: bool, code: u8| Scancode::from_u8(ext, code);
    match keys {
        "ctrl_alt_del" => vec![
            Operation::KeyPressed(sc(false, 0x1D)),
            Operation::KeyPressed(sc(false, 0x38)),
            Operation::KeyPressed(sc(true, 0x53)),
            Operation::KeyReleased(sc(true, 0x53)),
            Operation::KeyReleased(sc(false, 0x38)),
            Operation::KeyReleased(sc(false, 0x1D)),
        ],
        "win_r" => vec![
            Operation::KeyPressed(sc(true, 0x5B)),
            Operation::KeyPressed(sc(false, 0x13)),
            Operation::KeyReleased(sc(false, 0x13)),
            Operation::KeyReleased(sc(true, 0x5B)),
        ],
        "win_e" => vec![
            Operation::KeyPressed(sc(true, 0x5B)),
            Operation::KeyPressed(sc(false, 0x12)),
            Operation::KeyReleased(sc(false, 0x12)),
            Operation::KeyReleased(sc(true, 0x5B)),
        ],
        "win_d" => vec![
            Operation::KeyPressed(sc(true, 0x5B)),
            Operation::KeyPressed(sc(false, 0x20)),
            Operation::KeyReleased(sc(false, 0x20)),
            Operation::KeyReleased(sc(true, 0x5B)),
        ],
        "win_x" => vec![
            Operation::KeyPressed(sc(true, 0x5B)),
            Operation::KeyPressed(sc(false, 0x2D)),
            Operation::KeyReleased(sc(false, 0x2D)),
            Operation::KeyReleased(sc(true, 0x5B)),
        ],
        "win_l" => vec![
            Operation::KeyPressed(sc(true, 0x5B)),
            Operation::KeyPressed(sc(false, 0x26)),
            Operation::KeyReleased(sc(false, 0x26)),
            Operation::KeyReleased(sc(true, 0x5B)),
        ],
        "alt_tab" => vec![
            Operation::KeyPressed(sc(false, 0x38)),
            Operation::KeyPressed(sc(false, 0x0F)),
            Operation::KeyReleased(sc(false, 0x0F)),
            Operation::KeyReleased(sc(false, 0x38)),
        ],
        "ctrl_shift_esc" => vec![
            Operation::KeyPressed(sc(false, 0x1D)),
            Operation::KeyPressed(sc(false, 0x2A)),
            Operation::KeyPressed(sc(false, 0x01)),
            Operation::KeyReleased(sc(false, 0x01)),
            Operation::KeyReleased(sc(false, 0x2A)),
            Operation::KeyReleased(sc(false, 0x1D)),
        ],
        "ctrl_c" => ctrl_key_ops(0x2E),
        "ctrl_v" => ctrl_key_ops(0x2F),
        "ctrl_x" => ctrl_key_ops(0x2D),
        "ctrl_a" => ctrl_key_ops(0x1E),
        "ctrl_z" => ctrl_key_ops(0x2C),
        "ctrl_shift_z" => vec![
            Operation::KeyPressed(sc(false, 0x1D)),
            Operation::KeyPressed(sc(false, 0x2A)),
            Operation::KeyPressed(sc(false, 0x2C)),
            Operation::KeyReleased(sc(false, 0x2C)),
            Operation::KeyReleased(sc(false, 0x2A)),
            Operation::KeyReleased(sc(false, 0x1D)),
        ],
        "ctrl_y" => ctrl_key_ops(0x15),
        "ctrl_s" => ctrl_key_ops(0x1F),
        "ctrl_f" => ctrl_key_ops(0x21),
        _ => Vec::new(),
    }
}

fn ctrl_key_ops(code: u8) -> Vec<Operation> {
    let ctrl = Scancode::from_u8(false, 0x1D);
    let key = Scancode::from_u8(false, code);
    vec![
        Operation::KeyPressed(ctrl),
        Operation::KeyPressed(key),
        Operation::KeyReleased(key),
        Operation::KeyReleased(ctrl),
    ]
}

fn unicode_operations(text: &str) -> Vec<Operation> {
    // Cap per-burst Unicode text to 1024 chars to avoid flooding FastPath input.
    let mut ops = Vec::new();
    for ch in text.chars().take(1024) {
        if ch == '\n' {
            let ret = Scancode::from_u8(false, 0x1C);
            ops.push(Operation::KeyPressed(ret));
            ops.push(Operation::KeyReleased(ret));
        } else if ch != '\r' {
            ops.push(Operation::UnicodeKeyPressed(ch));
            ops.push(Operation::UnicodeKeyReleased(ch));
        }
    }
    ops
}

fn standard_clipboard_formats() -> [ClipboardFormat; 2] {
    [
        ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
        ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
    ]
}

struct PendingPaste {
    text: String,
    deadline: tokio::time::Instant,
}

async fn send_json_ws(ws_tx: &mpsc::Sender<Message>, val: serde_json::Value) -> bool {
    ws_tx
        .send(Message::Text(val.to_string().into()))
        .await
        .is_ok()
}

/// Runs the bidirectional live WebSocket channel <-> IronRDP session until disconnect, error, or cancellation.
pub async fn run_ws_rdp_session(
    ws_tx: mpsc::Sender<Message>,
    mut ws_rx: mpsc::Receiver<Message>,
    established: EstablishedRdp,
    transport_mode: &str,
    server_id: &str,
    cancel: CancellationToken,
) {
    let conn_res = established.connection_result;
    let activation_factory = conn_res.activation_factory;
    let mut refresh_rect_support = conn_res.refresh_rect_support;
    let mut suppress_output_support = conn_res.suppress_output_support;
    let mut desktop_w = conn_res.desktop_size.width;
    let mut desktop_h = conn_res.desktop_size.height;

    let mut image = DecodedImage::new(PixelFormat::RgbA32, desktop_w, desktop_h);
    let mut active_stage = ActiveStageBuilder {
        static_channels: conn_res.static_channels,
        user_channel_id: conn_res.user_channel_id,
        io_channel_id: conn_res.io_channel_id,
        message_channel_id: conn_res.message_channel_id,
        share_id: conn_res.share_id,
        compression_type: conn_res.compression_type,
        enable_server_pointer: false,
        pointer_software_rendering: false,
    }
    .build();

    let (mut rdp_reader, mut rdp_writer) = split_tokio_framed(established.framed);
    let mut clip_rx = established.clip_rx;
    let local_clip = established.local_clip;
    let mut input_db = InputDatabase::new();
    let mut allow_zlib = false;
    let mut last_activity = Instant::now();
    let mut idle_tick = tokio::time::interval(Duration::from_secs(30));

    let negotiated_protocol =
        crate::rdp::client::format_negotiated_protocol(conn_res.selected_protocol);
    // Announce session readiness to the browser UI
    let ready_ok = send_json_ws(
        &ws_tx,
        serde_json::json!({
            "type": "ready",
            "width": desktop_w,
            "height": desktop_h,
            "mode": transport_mode,
            "protocol": negotiated_protocol,
            "shared_dir": established.shared_dir_active,
            "cert_fingerprint": established.cert_info.as_ref().map(|c| c.fingerprint_sha256.as_str()),
        }),
    )
    .await;
    if !ready_ok {
        return;
    }

    let mut close_reason = "disconnected".to_string();
    let mut pending_clip_sync = false;
    let mut last_advertised_clip: Option<String> = None;
    let mut last_clip_ack_ok = false;
    let mut pending_paste: Option<PendingPaste> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                close_reason = "会话已锁定或被管理员终止".into();
                let _ = send_json_ws(&ws_tx, serde_json::json!({
                    "type": "closed",
                    "reason": close_reason,
                })).await;
                break;
            }
            _ = idle_tick.tick() => {
                if last_activity.elapsed() >= SESSION_IDLE_TIMEOUT {
                    close_reason = "远程桌面闲置超时（30 分钟），已自动断开".into();
                    let _ = send_json_ws(&ws_tx, serde_json::json!({
                        "type": "closed",
                        "reason": close_reason,
                    })).await;
                    break;
                }
            }
            // Fallback deadline for atomic clipboard_paste if server doesn't ack FormatList promptly
            _ = async {
                match pending_paste {
                    Some(ref p) => tokio::time::sleep_until(p.deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if let Some(_p) = pending_paste.take() {
                    let mut events = input_db.release_all();
                    events.extend(input_db.apply(combo_operations("ctrl_v")));
                    if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                        if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                            break;
                        }
                    }
                }
            }
            // Outbound CLIPRDR / clipboard events triggered by IronRDP callbacks
            maybe_clip = clip_rx.recv() => {
                if let Some(ev) = maybe_clip {
                    match ev {
                        WebClipEvent::Ready => {
                            if pending_clip_sync {
                                let staged = local_clip.get();
                                if !staged.is_empty() {
                                    if let Some(clip) = active_stage.get_svc_processor_mut::<CliprdrClient>() {
                                        if clip.is_ready() {
                                            let fmts = standard_clipboard_formats();
                                            if let Ok(msgs) = clip.initiate_copy(&fmts) {
                                                if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                                    if !write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await {
                                                        close_reason = "远端 RDP 连接写入中断或超时".into();
                                                        break;
                                                    }
                                                    last_advertised_clip = Some(staged);
                                                    last_clip_ack_ok = false;
                                                    pending_clip_sync = false;
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    pending_clip_sync = false;
                                }
                            }
                        }
                        WebClipEvent::FormatListAck(ok) => {
                            last_clip_ack_ok = ok;
                            if let Some(p) = pending_paste.take() {
                                let mut events = input_db.release_all();
                                if ok {
                                    events.extend(input_db.apply(combo_operations("ctrl_v")));
                                } else {
                                    events.extend(input_db.apply(unicode_operations(&p.text)));
                                }
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                        }
                        WebClipEvent::RemoteText(text) => {
                            // Remote Windows host now owns the clipboard.
                            last_advertised_clip = None;
                            last_clip_ack_ok = false;
                            if !send_json_ws(&ws_tx, serde_json::json!({
                                "type": "clipboard",
                                "text": text,
                            })).await {
                                break;
                            }
                        }
                        WebClipEvent::SendClipMsg(msg) => {
                            if let Some(clip) = active_stage.get_svc_processor_mut::<CliprdrClient>() {
                                let svc_res = match msg {
                                    ClipboardMessage::SendInitiateCopy(fmts) => clip.initiate_copy(&fmts),
                                    ClipboardMessage::SendFormatData(resp) => clip.submit_format_data(resp),
                                    ClipboardMessage::SendInitiatePaste(fmt_id) => clip.initiate_paste(fmt_id),
                                    ClipboardMessage::SendFileContentsResponse(resp) => clip.submit_file_contents(resp),
                                    _ => continue,
                                };
                                if let Ok(messages) = svc_res {
                                    if let Ok(frame) = active_stage.process_svc_processor_messages(messages) {
                                        if !write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await {
                                            close_reason = "远端 RDP 连接写入中断或超时".into();
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Inbound browser WebSocket commands (mouse, keyboard, Unicode, resize, clipboard)
            maybe_ws = ws_rx.recv() => {
                let Some(msg) = maybe_ws else {
                    close_reason = "浏览器已关闭远程桌面连接".into();
                    break;
                };
                match msg {
                    Message::Close(_) => {
                        close_reason = "用户主动断开".into();
                        break;
                    }
                    Message::Ping(p) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                        continue;
                    }
                    Message::Text(txt) => {
                        let Ok(cmd) = serde_json::from_str::<ClientWsCmd>(&txt) else {
                            continue;
                        };
                        if !matches!(cmd, ClientWsCmd::Ping | ClientWsCmd::Hello { .. }) {
                            last_activity = Instant::now();
                        }
                        match cmd {
                            ClientWsCmd::Hello { zlib } => {
                                allow_zlib = zlib;
                            }
                            ClientWsCmd::Ping => {
                                let _ = send_json_ws(&ws_tx, serde_json::json!({"type": "pong"})).await;
                            }
                            ClientWsCmd::MouseMove { x, y } => {
                                let pos = MousePosition {
                                    x: x.min(desktop_w.saturating_sub(1)),
                                    y: y.min(desktop_h.saturating_sub(1)),
                                };
                                let events = input_db.apply([Operation::MouseMove(pos)]);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::MouseDown { button, x, y } => {
                                let pos = MousePosition {
                                    x: x.min(desktop_w.saturating_sub(1)),
                                    y: y.min(desktop_h.saturating_sub(1)),
                                };
                                let events = apply_mouse_button(&mut input_db, pos, button, true);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::MouseUp { button, x, y } => {
                                let pos = MousePosition {
                                    x: x.min(desktop_w.saturating_sub(1)),
                                    y: y.min(desktop_h.saturating_sub(1)),
                                };
                                let events = apply_mouse_button(&mut input_db, pos, button, false);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::Wheel { dx, dy, x, y } => {
                                let pos = MousePosition {
                                    x: x.min(desktop_w.saturating_sub(1)),
                                    y: y.min(desktop_h.saturating_sub(1)),
                                };
                                let mut ops = vec![Operation::MouseMove(pos)];
                                if dy != 0 {
                                    ops.push(Operation::WheelRotations(WheelRotations {
                                        is_vertical: true,
                                        rotation_units: dy,
                                    }));
                                }
                                if dx != 0 {
                                    ops.push(Operation::WheelRotations(WheelRotations {
                                        is_vertical: false,
                                        rotation_units: dx,
                                    }));
                                }
                                let events = input_db.apply(ops);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::Key { down, scancode, extended } => {
                                let sc = Scancode::from_u8(extended, scancode);
                                let op = if down {
                                    Operation::KeyPressed(sc)
                                } else {
                                    Operation::KeyReleased(sc)
                                };
                                let events = input_db.apply([op]);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::Unicode { text } => {
                                let ops = unicode_operations(&text);
                                let events = input_db.apply(ops);
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::Combo { keys } => {
                                let ops = combo_operations(&keys);
                                if !ops.is_empty() {
                                    let mut events = input_db.release_all();
                                    events.extend(input_db.apply(ops));
                                    if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                        if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                            break;
                                        }
                                    }
                                }
                            }
                            ClientWsCmd::Clipboard { text } => {
                                if text.is_empty() {
                                    continue;
                                }
                                if last_clip_ack_ok && last_advertised_clip.as_deref() == Some(text.as_str()) {
                                    continue;
                                }
                                local_clip.set(text.clone());
                                let mut advertised = false;
                                if let Some(clip) = active_stage.get_svc_processor_mut::<CliprdrClient>() {
                                    if clip.is_ready() {
                                        let fmts = standard_clipboard_formats();
                                        if let Ok(msgs) = clip.initiate_copy(&fmts) {
                                            if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                                if write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await {
                                                    last_advertised_clip = Some(text);
                                                    last_clip_ack_ok = false;
                                                    pending_clip_sync = false;
                                                    advertised = true;
                                                }
                                            }
                                        }
                                    }
                                }
                                if !advertised {
                                    pending_clip_sync = true;
                                }
                            }
                            ClientWsCmd::ClipboardPaste { text } => {
                                if text.is_empty() {
                                    let mut events = input_db.release_all();
                                    events.extend(input_db.apply(combo_operations("ctrl_v")));
                                    if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                        if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                            break;
                                        }
                                    }
                                    continue;
                                }

                                let already_accepted = last_clip_ack_ok
                                    && last_advertised_clip.as_deref() == Some(text.as_str());
                                let mut sent_via_cliprdr = false;
                                if let Some(clip) = active_stage.get_svc_processor_mut::<CliprdrClient>() {
                                    if clip.is_ready() {
                                        if already_accepted {
                                            let mut events = input_db.release_all();
                                            events.extend(input_db.apply(combo_operations("ctrl_v")));
                                            if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                                if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                                    break;
                                                }
                                            }
                                            sent_via_cliprdr = true;
                                        } else {
                                            local_clip.set(text.clone());
                                            let fmts = standard_clipboard_formats();
                                            if let Ok(msgs) = clip.initiate_copy(&fmts) {
                                                if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                                    if write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await {
                                                        last_advertised_clip = Some(text.clone());
                                                        last_clip_ack_ok = false;
                                                        pending_clip_sync = false;
                                                        pending_paste = Some(PendingPaste {
                                                            text: text.clone(),
                                                            deadline: tokio::time::Instant::now()
                                                                + Duration::from_millis(250),
                                                        });
                                                        sent_via_cliprdr = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if !sent_via_cliprdr {
                                    // CLIPRDR channel not ready (e.g. Windows logon screen or GPO disabled):
                                    // stage clipboard for later and immediately inject via FastPath Unicode typing!
                                    local_clip.set(text.clone());
                                    pending_clip_sync = true;
                                    let mut events = input_db.release_all();
                                    events.extend(input_db.apply(unicode_operations(&text)));
                                    if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                        if !flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await {
                                            break;
                                        }
                                    }
                                }
                            }
                            ClientWsCmd::Resize { width, height } => {
                                let (w, h) = clamp_desktop_size(width, height);
                                if (w, h) != (desktop_w, desktop_h) {
                                    if let Some(Ok(frame)) = active_stage.encode_resize(
                                        u32::from(w),
                                        u32::from(h),
                                        Some(100),
                                        None,
                                    ) {
                                        if !write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await {
                                            close_reason = "远端 RDP 连接写入中断或超时".into();
                                            break;
                                        }
                                    }
                                }
                            }
                            ClientWsCmd::Refresh => {
                                if let Ok(frames) = active_stage.request_full_redraw(
                                    desktop_w,
                                    desktop_h,
                                    refresh_rect_support,
                                    suppress_output_support,
                                ) {
                                    let mut failed = false;
                                    for f in frames {
                                        if !write_rdp_frame_bounded(&mut rdp_writer, &f, &cancel).await {
                                            close_reason = "远端 RDP 连接写入中断或超时".into();
                                            failed = true;
                                            break;
                                        }
                                    }
                                    if failed {
                                        break;
                                    }
                                }
                            }
                            ClientWsCmd::ReleaseAll => {
                                let events = input_db.release_all();
                                if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &events) {
                                    let _ = flush_stage_outputs(&mut rdp_writer, &ws_tx, &image, outs, allow_zlib, &cancel).await;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Inbound Windows RDP server PDUs (bitmap updates, clipboard, resize/reactivation, disconnect)
            rdp_res = rdp_reader.read_pdu() => {
                let (action, payload) = match rdp_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        let raw = e.to_string();
                        if !raw.to_ascii_lowercase().contains("eof") {
                            warn!(server_id, error = %raw, "RDP read loop ended with error");
                        }
                        close_reason = "Windows 远程桌面已断开连接".into();
                        let _ = send_json_ws(&ws_tx, serde_json::json!({
                            "type": "closed",
                            "reason": close_reason,
                        })).await;
                        break;
                    }
                };
                let received_at = rdp_reader.last_read_at();
                let outputs = match active_stage.process(&mut image, action, &payload, received_at) {
                    Ok(o) => o,
                    Err(e) => {
                        warn!(server_id, error = %e, "RDP ActiveStage processing error");
                        close_reason = format!("RDP 协议处理异常：{e}");
                        let _ = send_json_ws(&ws_tx, serde_json::json!({
                            "type": "error",
                            "message": close_reason,
                        })).await;
                        break;
                    }
                };

                let mut should_terminate = false;
                let mut need_reactivate = false;

                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) => {
                            if !frame.is_empty()
                                && !write_rdp_frame_bounded(&mut rdp_writer, &frame, &cancel).await
                            {
                                close_reason = "远端 RDP 写入失败或超时".into();
                                should_terminate = true;
                                break;
                            }
                        }
                        ActiveStageOutput::GraphicsUpdate(rect) => {
                            if let Some(bin) = encode_rect_frame(&image, &rect, allow_zlib) {
                                let sent = tokio::select! {
                                    _ = cancel.cancelled() => false,
                                    res = ws_tx.send(Message::Binary(bin.into())) => res.is_ok(),
                                };
                                if !sent {
                                    should_terminate = true;
                                    break;
                                }
                            }
                        }
                        ActiveStageOutput::DeactivateAll => {
                            need_reactivate = true;
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            close_reason = format!("Windows 服务端结束了会话：{}", reason.description());
                            let _ = send_json_ws(&ws_tx, serde_json::json!({
                                "type": "closed",
                                "reason": close_reason,
                            })).await;
                            should_terminate = true;
                            break;
                        }
                        ActiveStageOutput::PointerHidden => {
                            let _ = send_json_ws(&ws_tx, serde_json::json!({
                                "type": "cursor",
                                "kind": "hidden",
                            })).await;
                        }
                        ActiveStageOutput::PointerDefault => {
                            let _ = send_json_ws(&ws_tx, serde_json::json!({
                                "type": "cursor",
                                "kind": "default",
                            })).await;
                        }
                        _ => {}
                    }
                }

                if should_terminate {
                    break;
                }

                // Handle Deactivation-Reactivation (e.g., server applied a dynamic resize!)
                if need_reactivate {
                    debug!(server_id, "handling RDP Deactivation-Reactivation sequence");
                    let mut framed = unsplit_tokio_framed(rdp_reader, rdp_writer);
                    let mut activation = activation_factory.create();
                    let mut buf = WriteBuf::new();
                    let mut reactivate_ok = true;
                    let reactivate_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                    loop {
                        if activation.state().is_terminal() {
                            break;
                        }
                        let step_res = tokio::select! {
                            _ = cancel.cancelled() => Err("cancelled".to_string()),
                            r = tokio::time::timeout_at(
                                reactivate_deadline,
                                ironrdp_tokio::single_sequence_step(&mut framed, &mut activation, &mut buf),
                            ) => match r {
                                Ok(Ok(())) => Ok(()),
                                Ok(Err(e)) => Err(e.to_string()),
                                Err(_) => Err("重协商超时 (15s)".to_string()),
                            }
                        };
                        if let Err(e) = step_res {
                            warn!(server_id, error = %e, "RDP reactivation failed");
                            close_reason = format!("RDP 分辨率重协商失败：{e}");
                            let _ = send_json_ws(&ws_tx, serde_json::json!({
                                "type": "error",
                                "message": close_reason,
                            })).await;
                            reactivate_ok = false;
                            break;
                        }
                    }
                    let (new_r, new_w) = split_tokio_framed(framed);
                    rdp_reader = new_r;
                    rdp_writer = new_w;
                    if !reactivate_ok {
                        break;
                    }
                    if let ConnectionActivationState::Finalized {
                        desktop_size,
                        share_id,
                        static_channel_chunk_size,
                        refresh_rect_support: rr,
                        suppress_output_support: so,
                        ..
                    } = activation.connection_activation_state()
                    {
                        let new_w = desktop_size.width;
                        let new_h = desktop_size.height;
                        refresh_rect_support = rr;
                        suppress_output_support = so;
                        active_stage.reactivate(
                            activation_factory.io_channel_id(),
                            activation_factory.user_channel_id(),
                            share_id,
                            false,
                            false,
                            static_channel_chunk_size,
                        );
                        desktop_w = new_w;
                        desktop_h = new_h;
                        last_advertised_clip = None;
                        last_clip_ack_ok = false;
                        image = DecodedImage::new(PixelFormat::RgbA32, new_w, new_h);
                        let _ = send_json_ws(&ws_tx, serde_json::json!({
                            "type": "resize",
                            "width": new_w,
                            "height": new_h,
                        })).await;
                    }
                }
            }
        }
    }

    // Attempt clean release_all + RDP graceful shutdown with a short bounded timeout
    let rel = input_db.release_all();
    if let Ok(outs) = active_stage.process_fastpath_input(&mut image, &rel) {
        for out in outs {
            if let ActiveStageOutput::ResponseFrame(frame) = out {
                let _ = tokio::time::timeout(Duration::from_secs(2), rdp_writer.write_all(&frame))
                    .await;
            }
        }
    }
    if let Ok(outs) = active_stage.graceful_shutdown() {
        for out in outs {
            if let ActiveStageOutput::ResponseFrame(frame) = out {
                let _ = tokio::time::timeout(Duration::from_secs(2), rdp_writer.write_all(&frame))
                    .await;
            }
        }
    }
    info!(server_id, reason = %close_reason, "Web RDP session ended");
}

/// Applies a browser mouse button transition while auto-healing stuck pressed buttons.
/// Without releasing a previously stuck button first, `ironrdp_input::Database::apply`
/// silently ignores repeated `MouseButtonPressed` events if a prior `mouseup` was dropped.
fn apply_mouse_button(
    input_db: &mut InputDatabase,
    pos: MousePosition,
    web_button: u8,
    pressed: bool,
) -> Vec<ironrdp_pdu::input::fast_path::FastPathInputEvent> {
    let mut ops = Vec::with_capacity(3);
    ops.push(Operation::MouseMove(pos));
    if let Some(btn) = MouseButton::from_web_button(web_button) {
        if pressed {
            if input_db.is_mouse_button_pressed(btn) {
                ops.push(Operation::MouseButtonReleased(btn));
            }
            ops.push(Operation::MouseButtonPressed(btn));
        } else {
            ops.push(Operation::MouseButtonReleased(btn));
        }
    }
    input_db.apply(ops).into_vec()
}

const RDP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

async fn write_rdp_frame_bounded<W: ironrdp_tokio::FramedWrite>(
    rdp_writer: &mut W,
    frame: &[u8],
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        res = tokio::time::timeout(RDP_WRITE_TIMEOUT, rdp_writer.write_all(frame)) => {
            matches!(res, Ok(Ok(())))
        }
    }
}

async fn flush_stage_outputs<W: ironrdp_tokio::FramedWrite>(
    rdp_writer: &mut W,
    ws_tx: &mpsc::Sender<Message>,
    image: &DecodedImage,
    outputs: Vec<ActiveStageOutput>,
    allow_zlib: bool,
    cancel: &CancellationToken,
) -> bool {
    for out in outputs {
        match out {
            ActiveStageOutput::ResponseFrame(frame) => {
                if !frame.is_empty() && !write_rdp_frame_bounded(rdp_writer, &frame, cancel).await {
                    return false;
                }
            }
            ActiveStageOutput::GraphicsUpdate(rect) => {
                if let Some(bin) = encode_rect_frame(image, &rect, allow_zlib) {
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = ws_tx.send(Message::Binary(bin.into())) => res.is_ok(),
                    };
                    if !sent {
                        return false;
                    }
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_pdu::input::fast_path::FastPathInputEvent;
    use ironrdp_pdu::input::mouse::PointerFlags;

    #[test]
    fn left_and_right_clicks_encode_expected_rdp_mouse_events() {
        let mut db = InputDatabase::new();
        let pos = MousePosition { x: 120, y: 240 };

        let down_left = apply_mouse_button(&mut db, pos, 0, true);
        assert!(down_left.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m)
                if m.flags == (PointerFlags::DOWN | PointerFlags::LEFT_BUTTON)
                    && m.x_position == 120
                    && m.y_position == 240
        )));
        let up_left = apply_mouse_button(&mut db, pos, 0, false);
        assert!(up_left.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m) if m.flags == PointerFlags::LEFT_BUTTON
        )));

        let down_right = apply_mouse_button(&mut db, pos, 2, true);
        assert!(down_right.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m)
                if m.flags == (PointerFlags::DOWN | PointerFlags::RIGHT_BUTTON)
        )));
        let up_right = apply_mouse_button(&mut db, pos, 2, false);
        assert!(up_right.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m) if m.flags == PointerFlags::RIGHT_BUTTON
        )));
    }

    #[test]
    fn repeated_mouse_down_auto_heals_dropped_mouse_up() {
        let mut db = InputDatabase::new();
        let pos1 = MousePosition { x: 100, y: 100 };
        let pos2 = MousePosition { x: 200, y: 220 };

        // Simulate mouseup being lost after first press
        let first = apply_mouse_button(&mut db, pos1, 0, true);
        assert!(db.is_mouse_button_pressed(MouseButton::Left));
        assert!(!first.is_empty());

        // Second press MUST release then re-press instead of being silently dropped
        let second = apply_mouse_button(&mut db, pos2, 0, true);
        assert!(second.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m) if m.flags == PointerFlags::LEFT_BUTTON
        )));
        assert!(second.iter().any(|ev| matches!(
            ev,
            FastPathInputEvent::MouseEvent(m)
                if m.flags == (PointerFlags::DOWN | PointerFlags::LEFT_BUTTON)
                    && m.x_position == 200
                    && m.y_position == 220
        )));
    }
}
