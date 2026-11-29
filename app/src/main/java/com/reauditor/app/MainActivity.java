package com.reauditor.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;

public class MainActivity extends Activity {
    private static final int PICK_APK = 101;
    private TextView txtResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        txtResult = (TextView) findViewById(R.id.txtResult);

        findViewById(R.id.btnPickApk).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*");
                startActivityForResult(i, PICK_APK);
            }
        });
        findViewById(R.id.btnRuntimeLog).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { readRuntimeLogs(); }
        });
        findViewById(R.id.btnAuthLab).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { showAuthLab(); }
        });
        findViewById(R.id.btnEnvLab).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { showEnvLab(); }
        });
        findViewById(R.id.btnShare).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent s = new Intent(Intent.ACTION_SEND);
                s.setType("text/plain");
                s.putExtra(Intent.EXTRA_SUBJECT, "RE-Auditor Report");
                s.putExtra(Intent.EXTRA_TEXT, txtResult.getText().toString());
                startActivity(Intent.createChooser(s, "إرسال التقرير:"));
            }
        });
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == PICK_APK && res == RESULT_OK && data != null && data.getData() != null) {
            final Uri uri = data.getData();
            txtResult.setText("[*] جاري فحص الملف...");
            new Thread(new Runnable() {
                public void run() { analyzeApk(uri); }
            }).start();
        }
    }

    private void analyzeApk(Uri uri) {
        StringBuilder sb = new StringBuilder();
        Set<String> urls = new LinkedHashSet<String>();
        Set<String> apis = new LinkedHashSet<String>();
        Set<String> ips = new LinkedHashSet<String>();
        Set<String> vulns = new LinkedHashSet<String>();

        Pattern urlPat = Pattern.compile("https?://[a-zA-Z0-9._:/?=&%-]{5,}");
        Pattern apiPat = Pattern.compile("^/(api|v1|v2|v3|auth|login|graphql|users|payment)[a-zA-Z0-9._/-]*$");
        Pattern ipPat = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
        Pattern hexPat = Pattern.compile("^[0-9a-fA-F]{32,64}$");

        try {
            InputStream is = getContentResolver().openInputStream(uri);
            ZipInputStream zis = new ZipInputStream(is);
            ZipEntry e;
            int dexCount = 0;

            while ((e = zis.getNextEntry()) != null) {
                String n = e.getName();
                boolean target = n.endsWith(".dex") || n.endsWith(".so")
                        || n.equals("resources.arsc") || n.equals("AndroidManifest.xml")
                        || (n.startsWith("assets/") && (n.endsWith(".json") || n.endsWith(".xml") || n.endsWith(".txt")));
                if (target) {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int len;
                    while ((len = zis.read(buf)) > 0) baos.write(buf, 0, len);
                    byte[] bytes = baos.toByteArray();

                    if (n.endsWith(".dex") && bytes.length >= 112) {
                        dexCount++;
                        ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
                        sb.append("=== ").append(n).append(" ===\n")
                          .append("Size: ").append(bb.getInt(0x20)).append(" bytes\n")
                          .append("Strings: ").append(bb.getInt(0x38))
                          .append(" | Types: ").append(bb.getInt(0x40)).append("\n")
                          .append("Methods: ").append(bb.getInt(0x58))
                          .append(" | Classes: ").append(bb.getInt(0x60)).append("\n\n");
                    }

                    if (n.endsWith(".so") && bytes.length >= 20
                            && bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F') {
                        String bits = (bytes[4] == 2) ? "64-bit" : (bytes[4] == 1 ? "32-bit" : "Unknown");
                        sb.append("=== Native Lib: ").append(n).append(" ===\n")
                          .append("Format: ELF ").append(bits).append(" | Size: ").append(bytes.length).append(" B\n\n");
                        String raw = new String(bytes, StandardCharsets.ISO_8859_1);
                        if (raw.contains(".symtab") || raw.contains(".debug_info")) {
                            vulns.add("[!] " + n + " يحتوي على Debug Symbols\n    الحل: استخدم strip قبل النشر.");
                        }
                    }

                    StringBuilder cur = new StringBuilder();
                    for (byte b : bytes) {
                        int c = b & 0xFF;
                        if (c >= 32 && c <= 126) cur.append((char) c);
                        else {
                            if (cur.length() >= 5) scanStr(cur.toString(), urlPat, apiPat, ipPat, hexPat, urls, apis, ips, vulns);
                            cur.setLength(0);
                        }
                    }
                    if (cur.length() >= 5) scanStr(cur.toString(), urlPat, apiPat, ipPat, hexPat, urls, apis, ips, vulns);
                }
                zis.closeEntry();
            }
            zis.close();

            if (dexCount == 0) sb.append("[!] لم يتم العثور على classes.dex\n\n");
            sb.append("=== السيرفرات والـ APIs ووظيفتها (").append(urls.size()).append(") ===\n");
            for (String u : urls) {
                sb.append(u.startsWith("http://") ? "[HTTP!] " : "[HTTPS] ").append(u)
                  .append("\n   الوظيفة: ").append(classify(u)).append("\n");
            }
            if (!apis.isEmpty()) {
                sb.append("\n=== مسارات API داخلية (").append(apis.size()).append(") ===\n");
                for (String p : apis) sb.append(" - ").append(p).append(" -> ").append(classify(p)).append("\n");
            }
            sb.append("\n=== عناوين IP (").append(ips.size()).append(") ===\n");
            for (String ip : ips) sb.append(" - ").append(ip).append("\n");
            sb.append("\n=== الثغرات والحلول (").append(vulns.size()).append(") ===\n");
            if (vulns.isEmpty()) sb.append("لا توجد مؤشرات خطرة واضحة.\n");
            else for (String v : vulns) sb.append(v).append("\n");
        } catch (Exception ex) {
            sb.append("[!] خطأ: ").append(ex.getMessage());
        }
        final String res = sb.toString();
        runOnUiThread(new Runnable() { public void run() { txtResult.setText(res); } });
    }

    private String classify(String u) {
        String l = u.toLowerCase();
        if (l.contains("login") || l.contains("auth") || l.contains("signin") || l.contains("token")) return "تسجيل دخول ومصادقة (Auth API)";
        if (l.contains("license") || l.contains("verify") || l.contains("activate")) return "تحقق من التراخيص والاشتراكات";
        if (l.contains("pay") || l.contains("stripe") || l.contains("fawry")) return "بوابة دفع إلكتروني";
        if (l.contains("firebase") || l.contains("firestore")) return "قاعدة بيانات Firebase";
        if (l.contains("google") || l.contains("maps")) return "خدمات Google";
        if (l.contains("/api/") || l.contains("/v1/") || l.contains("/v2/")) return "واجهة بيانات REST API";
        return "سيرفر أو رابط عام";
    }

    private void scanStr(String s, Pattern uP, Pattern aP, Pattern iP, Pattern hP,
                         Set<String> urls, Set<String> apis, Set<String> ips, Set<String> vulns) {
        Matcher m = uP.matcher(s);
        while (m.find()) {
            String u = m.group();
            urls.add(u);
            if (u.startsWith("http://")) vulns.add("[!] رابط HTTP غير آمن: " + u + "\n    الحل: استخدم HTTPS.");
            if (u.contains("firebaseio.com")) vulns.add("[!] Firebase DB: " + u + "\n    الحل: فعّل Security Rules.");
        }
        if (aP.matcher(s).matches()) apis.add(s);
        Matcher im = iP.matcher(s);
        while (im.find()) ips.add(im.group());
        if (s.contains("AES/ECB")) vulns.add("[!] تشفير ضعيف AES/ECB\n    الحل: استخدم AES/GCM/NoPadding.");
        if (hP.matcher(s).matches()) vulns.add("[!] مفتاح Hex طويل: " + s + "\n    الحل: انقله إلى Keystore أو السيرفر.");
        if (s.startsWith("AIza") && s.length() >= 35) vulns.add("[!] Google API Key: " + s + "\n    الحل: قيد صلاحيات المفتاح.");
        if (s.contains("setJavaScriptEnabled")) vulns.add("[!] WebView JS\n    الحل: اسمح بروابط HTTPS موثوقة فقط.");
        String lo = s.toLowerCase();
        if (lo.contains("password") || lo.contains("secret_key")) {
            String pv = s.length() > 55 ? s.substring(0, 55) + "..." : s;
            vulns.add("[!] نص حساس: " + pv + "\n    الحل: اجعل التحقق على السيرفر عبر HTTPS.");
        }
    }

    private void readRuntimeLogs() {
        txtResult.setText("[*] جاري قراءة سجلات التشغيل...");
        new Thread(new Runnable() {
            public void run() {
                StringBuilder out = new StringBuilder(), leaks = new StringBuilder();
                int cnt = 0;
                try {
                    Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-v", "brief", "-t", "120"});
                    BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                    String ln;
                    while ((ln = br.readLine()) != null) {
                        cnt++;
                        String lo = ln.toLowerCase();
                        if (lo.contains("password") || lo.contains("token") || lo.contains("secret") || lo.contains("http://"))
                            leaks.append("[!] ").append(ln).append("\n");
                        out.append(ln).append("\n");
                    }
                    p.waitFor();
                } catch (Exception ex) {
                    out.append("[!] خطأ: ").append(ex.getMessage());
                }
                StringBuilder sb = new StringBuilder();
                sb.append("=== Runtime Logcat (").append(cnt).append(" lines) ===\n")
                  .append("أمر تفعيل قراءة كل التطبيقات من الكمبيوتر:\n")
                  .append("adb shell pm grant ").append(getPackageName()).append(" android.permission.READ_LOGS\n\n");
                if (leaks.length() > 0) sb.append("=== تسريبات محتملة ===\n").append(leaks).append("\n");
                sb.append("=== السجلات ===\n").append(out);
                final String r = sb.toString();
                runOnUiThread(new Runnable() { public void run() { txtResult.setText(r); } });
            }
        }).start();
    }

    private void showAuthLab() {
        final EditText in = new EditText(this);
        in.setHint("اكتب كلمة مرور للتجربة...");
        new AlertDialog.Builder(this).setTitle("معمل أمان الدخول").setView(in)
            .setPositiveButton("اختبار", new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface d, int w) {
                    String p = in.getText().toString();
                    txtResult.setText("=== معمل أمان الدخول ===\nالمدخل: " + p + "\nSHA-256+Salt: " + sha256("AppSalt_2026" + p)
                        + "\n\nالقاعدة: التحقق الحقيقي يتم دائماً على السيرفر عبر HTTPS.");
                }
            }).setNegativeButton("إغلاق", null).show();
    }

    private void showEnvLab() {
        boolean dbg = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        txtResult.setText("=== معمل الحماية ===\nالجهاز: " + Build.MANUFACTURER + " " + Build.MODEL
            + "\nDebuggable: " + dbg + "\n\nلحماية التطبيقات: Signature Check + Play Integrity + HTTPS.");
    }

    private String sha256(String t) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(t.getBytes(StandardCharsets.UTF_8));
            StringBuilder h = new StringBuilder();
            for (byte b : d) h.append(String.format("%02x", b & 0xFF));
            return h.toString();
        } catch (Exception e) { return "Error"; }
    }
                                                      }
