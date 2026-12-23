package io.github.evilbob01.connectionmanager;

import android.content.Context;
import android.text.InputType;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;

/**
 * An invisible view that holds keyboard focus and passes on what is typed, on
 * the on-screen keyboard or a real one. Text is sent as it is composed: when
 * the keyboard changes its mind about a word, the difference is corrected
 * with backspaces, as in other terminal apps.
 */
class KeyView extends View {
    KeyView(Context context) {
        super(context);
        setFocusable(true);
        setFocusableInTouchMode(true);
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            setDefaultFocusHighlightEnabled(false);
        }
    }

    @Override
    public boolean onCheckIsTextEditor() {
        return true;
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo info) {
        // The password variation is what turns off suggestions and
        // autocorrect in the common keyboards; the text stays visible.
        info.inputType = InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        info.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN
                | EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_ACTION_NONE;
        return new Connection(this);
    }

    @Override
    public boolean onKeyDown(int code, KeyEvent e) {
        return key(e) || super.onKeyDown(code, e);
    }

    @Override
    public boolean onKeyUp(int code, KeyEvent e) {
        return key(e) || super.onKeyUp(code, e);
    }

    /** Returns false for keys the system should handle (Back, volume). */
    private static boolean key(KeyEvent e) {
        int code = e.getKeyCode();
        if (code == KeyEvent.KEYCODE_BACK || (e.isSystem() && code != KeyEvent.KEYCODE_MENU)) {
            return false;
        }
        boolean down = e.getAction() == KeyEvent.ACTION_DOWN;
        MainActivity.nativeKey(code, e.getMetaState(), down);
        int c = e.getUnicodeChar();
        if (down && !e.isCtrlPressed() && c >= 0x20 && c != 0x7f
                && (c & KeyCharacterMap.COMBINING_ACCENT) == 0) {
            MainActivity.nativeText(new String(Character.toChars(c)));
        }
        return true;
    }

    private static final class Connection extends BaseInputConnection {
        private String composing = "";

        Connection(View view) {
            super(view, false);
        }

        private void backspace(int count) {
            for (int i = 0; i < count; i++) {
                MainActivity.nativeKey(KeyEvent.KEYCODE_DEL, 0, true);
                MainActivity.nativeKey(KeyEvent.KEYCODE_DEL, 0, false);
            }
        }

        private void replaceComposing(String text) {
            int same = 0;
            int max = Math.min(composing.length(), text.length());
            while (same < max && composing.charAt(same) == text.charAt(same)) {
                same++;
            }
            // Not in the middle of a character made of two UTF-16 units.
            if (same > 0 && Character.isHighSurrogate(text.charAt(same - 1))) {
                same--;
            }
            backspace(composing.codePointCount(same, composing.length()));
            if (same < text.length()) {
                MainActivity.nativeText(text.substring(same));
            }
        }

        @Override
        public boolean setComposingText(CharSequence text, int cursor) {
            replaceComposing(text.toString());
            composing = text.toString();
            return true;
        }

        @Override
        public boolean commitText(CharSequence text, int cursor) {
            replaceComposing(text.toString());
            composing = "";
            return true;
        }

        @Override
        public boolean finishComposingText() {
            composing = "";
            return true;
        }

        @Override
        public boolean deleteSurroundingText(int before, int after) {
            backspace(before);
            return true;
        }

        @Override
        public boolean deleteSurroundingTextInCodePoints(int before, int after) {
            backspace(before);
            return true;
        }

        @Override
        public boolean sendKeyEvent(KeyEvent e) {
            key(e);
            return true;
        }

        @Override
        public boolean performEditorAction(int action) {
            MainActivity.nativeKey(KeyEvent.KEYCODE_ENTER, 0, true);
            MainActivity.nativeKey(KeyEvent.KEYCODE_ENTER, 0, false);
            return true;
        }
    }
}
