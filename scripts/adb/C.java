package org.athenafarm.dv;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

// Control receiver for adbprobe.sh: the shell may not start D directly (BIND_VPN_SERVICE), so it sends
//   am broadcast -f 0x20 -n <pkg>/org.athenafarm.dv.C -a start|stop|pdns [extras]
// and this forwards the intent to D inside the app (the app is on the power-save allowlist, so it may start services).
public class C extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        try {
            Intent s = new Intent(i).setClass(c, D.class);
            s.setAction(i.getAction());
            c.startService(s);
        } catch (Throwable e) {
            Log.i(D.T, c.getPackageName() + " control failed " + e);
        }
    }
}
