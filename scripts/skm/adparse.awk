# adparse.awk: reads `dumpsys activity top`, looks only at YouTube's activity view hierarchy and prints one line:
#   yt prog skip skipEnabled cx cy l t r b hitInSkip hitName nviews
# yt=1 if a YouTube activity hierarchy was dumped; prog/skip=1 if ad_progress_text / skip_ad_button is effectively
# visible (the view and all its ancestors V, non-zero size). cx,cy = centre of skip_ad_button in screen px (sum of the
# parents' left/top; the activity window starts at 0,0). hitInSkip=1 if the topmost visible clickable view under
# (cx,cy) is skip_ad_button or one of its descendants (what a tap there would reach). The hit test only looks inside
# the player (watch_player subtree): views elsewhere are placed with translations that toString() does not show, so
# their summed positions are wrong (run 47989035069: the like/share row "covered" the button). Runs with Android's awk
# (one-true-awk) as the shell uid.
function num(s) { return s + 0 }
BEGIN { vis[0] = 1; ax[0] = 0; ay[0] = 0; inyt = 0; invh = 0; prog = 0; skip = 0; sen = 0; cx = -1; cy = -1; L = T = R = B = -1; yt = 0; nv = 0; nc = 0; sd = -1; wpd = -1; sawwp = 0 }
/^  ACTIVITY / { inyt = ($2 ~ /^com\.google\.android\.youtube\//); invh = 0; next }
inyt && /View Hierarchy:/ { invh = 1; yt = 1; match($0, /^ */); vhind = RLENGTH; next }
invh {
	match($0, /^ */); ind = RLENGTH
	if (ind <= vhind) { invh = 0; next }
	d = int((ind - vhind) / 2)
	line = substr($0, ind + 1)
	# leaving the skip button's subtree
	if (sd >= 0 && d <= sd) sd = -1
	if (wpd >= 0 && d <= wpd) wpd = -1
	o = index(line, "{")
	if (o == 0) { ax[d] = 0; ay[d] = 0; vis[d] = 1; next }   # DecorView@...[Title]: window root at 0,0
	n = split(substr(line, o + 1), f, " ")
	if (n < 4) next
	fl = f[2]; b = f[4]
	k = split(b, q, ",")
	if (k != 3) next
	l = num(q[1]); bot = num(q[3]); s = q[2]
	i = index(substr(s, 2), "-") + 1          # separator after top (top may be negative)
	t = num(substr(s, 1, i - 1)); r = num(substr(s, i + 1))
	ax[d] = ax[d - 1] + l; ay[d] = ay[d - 1] + t
	vis[d] = (d == 0 ? 1 : vis[d - 1]) && substr(fl, 1, 1) == "V"
	w = r - l; h = bot - t
	name = ""
	for (j = 5; j <= n; j++) if (f[j] ~ /id\//) { name = f[j]; sub(/^.*id\//, "", name); sub(/}.*$/, "", name); break }
	nv++
	if (name == "watch_player") { wpd = d; sawwp = 1 }
	if (name == "ad_progress_text" && vis[d] && w > 0 && h > 0) prog = 1
	if (name == "skip_ad_button" && vis[d] && w > 0 && h > 0) {
		skip = 1; sen = (substr(fl, 3, 1) == "E"); L = ax[d]; T = ay[d]; R = L + w; B = T + h
		cx = int(L + w / 2); cy = int(T + h / 2); sd = d
	}
	if (vis[d] && w > 0 && h > 0 && substr(fl, 7, 1) == "C") {
		nc++; cl[nc] = ax[d]; ct[nc] = ay[d]; cr[nc] = ax[d] + w; cb[nc] = ay[d] + h; cn[nc] = (name == "" ? "?" : name)
		cs[nc] = (sd >= 0 && (d > sd || name == "skip_ad_button")); cw[nc] = (wpd >= 0 && d > wpd)
	}
}
END {
	hit = "-"; his = 0
	if (skip) for (j = 1; j <= nc; j++) if ((cw[j] || !sawwp) && cx >= cl[j] && cx < cr[j] && cy >= ct[j] && cy < cb[j]) { hit = cn[j]; his = (cs[j] || cn[j] ~ /skip_ad/) }
	print yt, prog, skip, sen, cx, cy, L, T, R, B, his, hit, nv
}
