package org.athenafarm.ov;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

// Another VPN app for situations.py: takes the VPN over, for 10.99.0.0/16 only, so the rest goes out as without a VPN
public class V extends VpnService {
    private ParcelFileDescriptor fd;

    @Override
    public int onStartCommand(Intent i, int flags, int id) {
        try {
            if (fd != null) fd.close();
            fd = null;
            if (i != null && "stop".equals(i.getAction())) {
                stopSelf();
                return START_NOT_STICKY;
            }
            Intent p = VpnService.prepare(this);
            fd = new Builder().addAddress("10.99.0.2", 32).addRoute("10.99.0.0", 16).setSession("FarmOther").establish();
            Log.i("FarmOther", "consent needed=" + (p != null) + " established=" + (fd != null));
        } catch (Exception e) {
            Log.e("FarmOther", "failed", e);
        }
        return START_NOT_STICKY;
    }
}
