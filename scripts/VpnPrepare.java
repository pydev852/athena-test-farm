// VpnPrepare: another app takes the VPN slot, as when the user accepts another VPN app's consent dialog: Android revokes
// the VPN that runs. As root with app_process:  VpnPrepare <package that gets the slot>
import java.lang.reflect.Method;

public class VpnPrepare {
    public static void main(String[] args) throws Exception {
        for (String[] s : new String[][]{{"vpn_management", "android.net.IVpnManager$Stub"}, {"connectivity", "android.net.IConnectivityManager$Stub"}}) {
            Object svc;
            try {
                Object b = Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, s[0]);
                svc = Class.forName(s[1]).getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
            } catch (Throwable t) {
                System.out.println(s[0] + ": " + t);
                continue;
            }
            for (Method m : svc.getClass().getMethods()) {
                if (!m.getName().equals("prepareVpn")) continue;
                try {
                    System.out.println("prepareVpn -> " + m.invoke(svc, null, args[0], 0));
                } catch (Throwable t) {
                    System.out.println("prepareVpn failed: " + (t.getCause() != null ? t.getCause() : t));
                }
                return;
            }
        }
    }
}
