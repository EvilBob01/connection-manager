package io.github.evilbob01.connectionmanager;

import android.app.Activity;
import android.app.NativeActivity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * The app itself is the Rust library that NativeActivity starts. This class
 * gives it what only Java can reach: the on-screen keyboard, the clipboard,
 * the file picker and the space taken by system bars. See src/android.rs.
 */
public class MainActivity extends NativeActivity {
    static {
        // NativeActivity also loads it, but not for the native methods below.
        System.loadLibrary("connection_manager");
    }

    private static final int PICK_FILE = 1;
    private static final int MAX_FILE = 64 * 1024;

    private KeyView keys;
    private ClipboardManager clipboard;

    static native void nativeTouch(int action, int id, float x, float y);

    static native void nativeText(String text);

    static native void nativeKey(int code, int meta, boolean down);

    static native void nativeInsets(int left, int top, int right, int bottom);

    static native void nativeFile(String name, byte[] data);

    static native void nativeBack();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // NativeActivity hands all input to native code, bypassing the
        // keyboard's text input. Take it back; it is passed on from here.
        getWindow().takeInputQueue(null);
        // NativeActivity also drops the manifest's setting for the keyboard,
        // which would then open with the app.
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN
                | WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);

        keys = new KeyView(this);
        addContentView(keys, new ViewGroup.LayoutParams(1, 1));
        keys.requestFocus();

        // Draw under the system bars; the app keeps clear of the insets.
        View decor = getWindow().getDecorView();
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
        } else {
            decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        }
        decor.setOnApplyWindowInsetsListener((v, in) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets i = in.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                nativeInsets(i.left, i.top, i.right, i.bottom);
            } else {
                nativeInsets(in.getSystemWindowInsetLeft(), in.getSystemWindowInsetTop(),
                        in.getSystemWindowInsetRight(), in.getSystemWindowInsetBottom());
            }
            return v.onApplyWindowInsets(in);
        });
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        // The native event loop cannot be started twice in one process.
        System.exit(0);
    }

    @Override
    public void onBackPressed() {
        nativeBack();
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent e) {
        int action = e.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE || action == MotionEvent.ACTION_CANCEL) {
            for (int i = 0; i < e.getPointerCount(); i++) {
                nativeTouch(action, e.getPointerId(i), e.getX(i), e.getY(i));
            }
        } else {
            int i = e.getActionIndex();
            if (action == MotionEvent.ACTION_POINTER_DOWN) {
                action = MotionEvent.ACTION_DOWN;
            } else if (action == MotionEvent.ACTION_POINTER_UP) {
                action = MotionEvent.ACTION_UP;
            }
            nativeTouch(action, e.getPointerId(i), e.getX(i), e.getY(i));
        }
        return true;
    }

    // Called from Rust, on its own thread.

    void showKeyboard(boolean show) {
        runOnUiThread(() -> {
            InputMethodManager imm =
                    (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (show) {
                keys.requestFocus();
                imm.showSoftInput(keys, 0);
            } else {
                imm.hideSoftInputFromWindow(keys.getWindowToken(), 0);
            }
        });
    }

    void setClipboard(String text) {
        runOnUiThread(() -> clipboard.setPrimaryClip(ClipData.newPlainText("", text)));
    }

    String getClipboard() {
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            return "";
        }
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        return text == null ? "" : text.toString();
    }

    void toBackground() {
        runOnUiThread(() -> moveTaskToBack(true));
    }

    void pickFile() {
        runOnUiThread(() -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            try {
                startActivityForResult(i, PICK_FILE);
            } catch (android.content.ActivityNotFoundException e) {
                nativeFile("", null);
            }
        });
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != PICK_FILE || result != Activity.RESULT_OK || data == null) {
            return;
        }
        Uri uri = data.getData();
        // The provider may be slow (cloud storage), so not on this thread.
        new Thread(() -> {
            try {
                nativeFile(fileName(uri), read(uri));
            } catch (Exception e) {
                nativeFile("", null);
            }
        }).start();
    }

    private String fileName(Uri uri) {
        try (Cursor c = getContentResolver().query(
                uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && c.getString(0) != null) {
                return c.getString(0);
            }
        }
        return "key";
    }

    /** At most one byte more than MAX_FILE, so that Rust can tell it is too big. */
    private byte[] read(Uri uri) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while (out.size() <= MAX_FILE && (n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }
}
