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

    public static void main(String[] a) throws Exception {
        Looper.prepareMainLooper();
        Object at = Class.forName("android.app.ActivityThread").getMethod("systemMain").invoke(null);
        Context sys = (Context) at.getClass().getMethod("getSystemContext").invoke(at);
        Context ctx = new Shell(sys);
        // app_process does not run the framework initializers that a zygote-forked app gets
        try {
            Class<?> msm = Class.forName("android.media.MediaServiceManager");
            Class.forName("android.media.MediaFrameworkInitializer").getMethod("setMediaServiceManager", msm)
                    .invoke(null, msm.getConstructor().newInstance());
        } catch (Throwable t) { System.out.println("init: " + t); }
        MediaSessionManager m = (MediaSessionManager) ctx.getSystemService(Context.MEDIA_SESSION_SERVICE);
        List<MediaController> l = m.getActiveSessions(null);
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
