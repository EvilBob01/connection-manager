//! The Android side: the entry point, and the bridge to MainActivity.java for
//! input, the clipboard, the file picker and the space under system bars.
//!
//! Java passes touches and keys in on the UI thread; they wait in a queue
//! that [`feed_input`] empties into egui at the start of each frame.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use android_activity::AndroidApp;
use eframe::egui::{
    self, Event, Key, Modifiers, PointerButton, TouchDeviceId, TouchId, TouchPhase,
};
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jfloat, jint};
use jni::{JNIEnv, JavaVM};

use crate::remote::keys::Picked;

static APP: OnceLock<AndroidApp> = OnceLock::new();
static CTX: OnceLock<egui::Context> = OnceLock::new();
static INPUT: Mutex<Vec<Event>> = Mutex::new(Vec::new());
/// The finger that acts as the mouse: the first one down.
static POINTER: Mutex<Option<jint>> = Mutex::new(None);
/// Left, top, right, bottom, in pixels.
static INSETS: Mutex<[i32; 4]> = Mutex::new([0; 4]);
static BACK: Mutex<bool> = Mutex::new(false);
static PICKED: Mutex<Option<Picked>> = Mutex::new(None);

#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    // Debug messages in test builds, and only this app's own.
    let debug = cfg!(debug_assertions) || option_env!("CM_DEBUG").is_some();
    android_logger::init_once(
        android_logger::Config::default()
            .with_tag("connection-manager")
            .with_max_level(log::LevelFilter::Debug)
            .with_filter(
                android_logger::FilterBuilder::new()
                    .filter_level(log::LevelFilter::Info)
                    .filter_module(
                        "connection_manager",
                        if debug {
                            log::LevelFilter::Debug
                        } else {
                            log::LevelFilter::Info
                        },
                    )
                    .build(),
            ),
    );
    std::panic::set_hook(Box::new(|info| log::error!("{info}")));
    let _ = APP.set(app.clone());
    let options = eframe::NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };
    let result = eframe::run_native(
        "connection-manager",
        options,
        Box::new(|cc| {
            let _ = CTX.set(cc.egui_ctx.clone());
            let store = crate::config::Store::load_default()
                .map_err(|e| format!("cannot load settings: {e:#}"))?;
            Ok(Box::new(crate::app::App::new(cc, store)))
        }),
    );
    if let Err(e) = result {
        log::error!("could not start: {e}");
    }
}

/// The app's private folder.
pub fn files_dir() -> PathBuf {
    APP.get()
        .and_then(|a| a.internal_data_path())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Hand egui what has happened since the last frame.
pub fn feed_input(ctx: &egui::Context, raw: &mut egui::RawInput) {
    let ppp = ctx.pixels_per_point();
    raw.events
        .extend(INPUT.lock().unwrap().drain(..).map(|e| match e {
            Event::PointerMoved(p) => Event::PointerMoved(p / ppp),
            Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers,
            } => Event::PointerButton {
                pos: pos / ppp,
                button,
                pressed,
                modifiers,
            },
            Event::Touch {
                device_id,
                id,
                phase,
                pos,
                force,
            } => Event::Touch {
                device_id,
                id,
                phase,
                pos: pos / ppp,
                force,
            },
            e => e,
        }));
    let [left, top, right, bottom] = INSETS.lock().unwrap().map(|v| v as f32 / ppp);
    raw.safe_area_insets = Some(egui::SafeAreaInsets(egui::epaint::MarginF32 {
        left,
        right,
        top,
        bottom,
    }));
}

/// Whether the Back button or gesture was used since the last call.
pub fn take_back() -> bool {
    std::mem::take(&mut BACK.lock().unwrap())
}

fn push(events: impl IntoIterator<Item = Event>) {
    INPUT.lock().unwrap().extend(events);
    repaint();
}

fn repaint() {
    if let Some(ctx) = CTX.get() {
        ctx.request_repaint();
    }
}

/// Call into MainActivity. None if it failed; Java exceptions are logged.
fn call<R>(f: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<R>) -> Option<R> {
    let app = APP.get()?;
    // SAFETY: both pointers are valid for as long as android_main runs.
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }.ok()?;
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };
    let mut env = vm.attach_current_thread().ok()?;
    let result = env.with_local_frame(16, |env| f(env, &activity));
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
    result
        .inspect_err(|e| log::warn!("calling Java failed: {e}"))
        .ok()
}

fn call_void(method: &str) {
    call(|env, activity| env.call_method(activity, method, "()V", &[]).map(|_| ()));
}

pub fn show_keyboard(show: bool) {
    log::debug!("keyboard: {show}");
    call(|env, activity| {
        env.call_method(
            activity,
            "showKeyboard",
            "(Z)V",
            &[JValue::Bool(show.into())],
        )
        .map(|_| ())
    });
}

/// Leave the app running and go back to the home screen.
pub fn to_background() {
    call_void("toBackground");
}

pub fn set_clipboard(text: &str) {
    call(|env, activity| {
        let text = env.new_string(text)?;
        env.call_method(
            activity,
            "setClipboard",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&text)],
        )
        .map(|_| ())
    });
}

pub fn clipboard() -> Option<String> {
    call(|env, activity| {
        let text = env
            .call_method(activity, "getClipboard", "()Ljava/lang/String;", &[])?
            .l()?;
        Ok(String::from(env.get_string(&JString::from(text))?))
    })
    .filter(|t| !t.is_empty())
}

/// Open the system's file picker; the file's name and text go to `out`.
pub fn pick_file(out: Picked) {
    *PICKED.lock().unwrap() = Some(out);
    call_void("pickFile");
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeTouch(
    _: JNIEnv,
    _: JClass,
    action: jint,
    id: jint,
    x: jfloat,
    y: jfloat,
) {
    // MotionEvent.ACTION_*: 0 down, 1 up, 2 move, 3 cancel.
    let phase = match action {
        0 => TouchPhase::Start,
        1 => TouchPhase::End,
        2 => TouchPhase::Move,
        3 => TouchPhase::Cancel,
        _ => return,
    };
    let pos = egui::pos2(x, y);
    let mut events = vec![Event::Touch {
        device_id: TouchDeviceId(0),
        id: TouchId(id as u64),
        phase,
        pos,
        force: None,
    }];
    let button = |pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let mut pointer = POINTER.lock().unwrap();
    if phase == TouchPhase::Start && pointer.is_none() {
        *pointer = Some(id);
        events.extend([Event::PointerMoved(pos), button(true)]);
    } else if *pointer == Some(id) {
        match phase {
            TouchPhase::Move => events.push(Event::PointerMoved(pos)),
            TouchPhase::End => {
                *pointer = None;
                events.extend([button(false), Event::PointerGone]);
            }
            _ => {
                *pointer = None;
                events.push(Event::PointerGone);
            }
        }
    }
    drop(pointer);
    push(events);
}

fn press(key: Key, modifiers: Modifiers, pressed: bool) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers,
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeText(
    mut env: JNIEnv,
    _: JClass,
    text: JString,
) {
    let Ok(text) = env.get_string(&text).map(String::from) else {
        return;
    };
    let mut events = Vec::new();
    for (i, line) in text.replace("\r\n", "\n").split('\n').enumerate() {
        if i > 0 {
            events.push(press(Key::Enter, Modifiers::NONE, true));
            events.push(press(Key::Enter, Modifiers::NONE, false));
        }
        if !line.is_empty() {
            events.push(Event::Text(line.to_string()));
        }
    }
    push(events);
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeKey(
    _: JNIEnv,
    _: JClass,
    code: jint,
    meta: jint,
    down: jboolean,
) {
    let Some(key) = key_from_code(code) else {
        return;
    };
    let ctrl = meta & 0x1000 != 0;
    let modifiers = Modifiers {
        alt: meta & 0x02 != 0,
        ctrl,
        shift: meta & 0x01 != 0,
        mac_cmd: false,
        command: ctrl,
    };
    push([press(key, modifiers, down != 0)]);
}

/// android.view.KeyEvent.KEYCODE_* to egui's names.
fn key_from_code(code: jint) -> Option<Key> {
    let letter = |base: jint, first: u8| {
        Key::from_name(&((first + (code - base) as u8) as char).to_string())
    };
    Some(match code {
        7..=16 => return letter(7, b'0'),
        29..=54 => return letter(29, b'A'),
        131..=142 => return Key::from_name(&format!("F{}", code - 130)),
        19 => Key::ArrowUp,
        20 => Key::ArrowDown,
        21 => Key::ArrowLeft,
        22 => Key::ArrowRight,
        // Enter, the D-pad's centre and the number pad's Enter
        66 | 23 | 160 => Key::Enter,
        61 => Key::Tab,
        62 => Key::Space,
        67 => Key::Backspace,
        111 => Key::Escape,
        112 => Key::Delete,
        92 => Key::PageUp,
        93 => Key::PageDown,
        122 => Key::Home,
        123 => Key::End,
        124 => Key::Insert,
        55 => Key::Comma,
        56 => Key::Period,
        68 => Key::Backtick,
        69 => Key::Minus,
        70 => Key::Equals,
        71 => Key::OpenBracket,
        72 => Key::CloseBracket,
        73 => Key::Backslash,
        74 => Key::Semicolon,
        75 => Key::Quote,
        76 => Key::Slash,
        _ => return None,
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeInsets(
    _: JNIEnv,
    _: JClass,
    left: jint,
    top: jint,
    right: jint,
    bottom: jint,
) {
    log::debug!("insets: {left} {top} {right} {bottom}");
    *INSETS.lock().unwrap() = [left, top, right, bottom];
    repaint();
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeBack(
    _: JNIEnv,
    _: JClass,
) {
    *BACK.lock().unwrap() = true;
    repaint();
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_evilbob01_connectionmanager_MainActivity_nativeFile(
    mut env: JNIEnv,
    _: JClass,
    name: JString,
    data: JByteArray,
) {
    let Some(out) = PICKED.lock().unwrap().take() else {
        return;
    };
    let result = if data.is_null() {
        Err("Cannot read that file.".to_string())
    } else {
        let name = env.get_string(&name).map(String::from).unwrap_or_default();
        match env.convert_byte_array(&data) {
            Ok(bytes) if bytes.len() > 64 * 1024 => {
                Err("That file is too big to be a private key.".to_string())
            }
            Ok(bytes) => Ok((name, String::from_utf8_lossy(&bytes).into_owned())),
            Err(e) => Err(format!("Cannot read that file: {e}")),
        }
    };
    *out.lock().unwrap() = Some(result);
    repaint();
}
