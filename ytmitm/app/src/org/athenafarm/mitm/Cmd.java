package org.athenafarm.mitm;

import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.util.Base64;
import android.util.Log;
import java.io.InputStream;
import java.net.URL;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;

// Test helper for ytmitm.yml. Commands come in as explicit broadcasts (am broadcast -n ... --es op <op>) and the result
// is returned as the broadcast's result data (printed by am) and logged under the tag MitmCmd.
//   op=ca      --es der <base64 DER>  DevicePolicyManager.installCaCert as device or profile owner
//   op=enable                          setProfileEnabled + setProfileName for a managed profile created with pm
//   op=list                            getInstalledCaCerts count
//   op=probe   --es url <https url>    HTTPS GET with this app's trust (user + system CAs), reports the server cert issuer
public class Cmd extends BroadcastReceiver {
	@Override
	public void onReceive(final Context ctx, final Intent intent) {
		final PendingResult pr = goAsync();
		new Thread(() -> {
			String r;
			try {
				r = run(ctx, intent);
			} catch (Throwable t) {
				r = "ERR " + t;
			}
			Log.i("MitmCmd", r);
			pr.setResultData(r);
			pr.finish();
		}).start();
	}

	private static String run(Context ctx, Intent in) throws Exception {
		DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
		ComponentName admin = new ComponentName(ctx, Admin.class);
		String op = in.getStringExtra("op");
		String who = "user=" + android.os.Process.myUserHandle().hashCode() + " do=" + dpm.isDeviceOwnerApp(ctx.getPackageName())
				+ " po=" + dpm.isProfileOwnerApp(ctx.getPackageName());
		if ("ca".equals(op)) {
			byte[] der = Base64.decode(in.getStringExtra("der"), Base64.DEFAULT);
			boolean ok = dpm.installCaCert(admin, der);
			return "ca " + who + " installCaCert=" + ok + " hasCaCertInstalled=" + dpm.hasCaCertInstalled(admin, der);
		}
		if ("enable".equals(op)) {
			dpm.setProfileName(admin, "Work");
			dpm.setProfileEnabled(admin);
			return "enable " + who;
		}
		if ("list".equals(op)) {
			return "list " + who + " installed=" + dpm.getInstalledCaCerts(admin).size();
		}
		if ("probe".equals(op)) {
			HttpsURLConnection c = (HttpsURLConnection) new URL(in.getStringExtra("url")).openConnection();
			c.setConnectTimeout(15000);
			c.setReadTimeout(15000);
			try {
				int code = c.getResponseCode();
				Certificate[] chain = c.getServerCertificates();
				String issuer = chain.length > 0 ? ((X509Certificate) chain[0]).getIssuerX500Principal().getName() : "-";
				try (InputStream s = code < 400 ? c.getInputStream() : c.getErrorStream()) {
					if (s != null) while (s.read(new byte[4096]) > 0) {}
				}
				return "probe " + who + " code=" + code + " issuer=" + issuer;
			} finally {
				c.disconnect();
			}
		}
		return "unknown op " + op + " " + who;
	}
}
