// MCtl: media session control as the shell uid (what a Shizuku app can do with MEDIA_CONTENT_CONTROL).
// app_process -Djava.class.path=/data/local/tmp/mctl.dex /system/bin MCtl <pkg> state|seek <ms>|seekend|skip|ff|next
import android.content.Context;
import android.content.ContextWrapper;
import android.media.MediaMetadata;
import android.media.session.MediaController;
import android.media.session.MediaSessionManager;
import android.media.session.PlaybackState;
import android.os.Looper;
import java.util.List;

public class MCtl {
    static class Shell extends ContextWrapper {
        Shell(Context b) { super(b); }
        @Override public String getPackageName() { return "com.android.shell"; }
        @Override public String getOpPackageName() { return "com.android.shell"; }
        @Override public Context getApplicationContext() { return this; }
    }

    public static void main(String[] a) {
        try { run(a); } catch (Throwable t) { t.printStackTrace(System.out); }
        System.exit(0);
    }

    static void run(String[] a) throws Exception {
        Looper.prepareMainLooper();
        Object at = Class.forName("android.app.ActivityThread").getMethod("systemMain").invoke(null);
        Context sys = (Context) at.getClass().getMethod("getSystemContext").invoke(at);
        Context ctx = new Shell(sys);
        // no MediaSessionManager in app_process (its MediaServiceManager is never set): ask the binder directly
        Object sm = Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, "media_session");
        Object ism = Class.forName("android.media.session.ISessionManager$Stub").getMethod("asInterface", android.os.IBinder.class).invoke(null, sm);
        Object res = null;
        for (java.lang.reflect.Method mt : ism.getClass().getMethods()) {
            if (mt.getName().equals("getSessions") && mt.getParameterTypes().length == 2) {
                res = mt.invoke(ism, null, 0);
                break;
            }
        }
        if (res != null && !(res instanceof List)) res = res.getClass().getMethod("getList").invoke(res);
        java.util.ArrayList<MediaController> l = new java.util.ArrayList<>();
        for (Object o : (List<?>) res) l.add(new MediaController(ctx, (android.media.session.MediaSession.Token) o));
        for (MediaController c : l) {
            if (!c.getPackageName().equals(a[0])) continue;
            PlaybackState st = c.getPlaybackState();
            MediaMetadata md = c.getMetadata();
            long dur = md == null ? -1 : md.getLong(MediaMetadata.METADATA_KEY_DURATION);
            String title = md == null ? null : md.getString(MediaMetadata.METADATA_KEY_TITLE);
            System.out.println("session " + c.getTag() + " state=" + (st == null ? null : st.getState()) + " pos="
                    + (st == null ? -1 : st.getPosition()) + " actions=0x" + Long.toHexString(st == null ? 0 : st.getActions())
                    + " dur=" + dur + " title=" + title);
            if (a.length < 2 || a[1].equals("state")) continue;
            MediaController.TransportControls t = c.getTransportControls();
            switch (a[1]) {
                case "seek": t.seekTo(Long.parseLong(a[2])); break;
                case "seekend": t.seekTo(Math.max(0, dur - 1000)); break;
                case "ff": t.fastForward(); break;
                case "next": t.skipToNext(); break;
                case "skip": t.seekTo((st == null ? 0 : st.getPosition()) + 30000); break;
            }
            System.out.println("sent " + a[1]);
        }
        System.exit(0);
    }
}
