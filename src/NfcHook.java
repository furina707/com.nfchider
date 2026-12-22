package com.nfchider;

import android.content.ContextWrapper;
import android.content.pm.FeatureInfo;
import android.nfc.NfcAdapter;
import android.nfc.NfcManager;
import android.util.Log;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;

import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedModule;

/**
 * NFC Hider — self-contained, always-on.
 *
 * Cuts every Java-layer entry point that can reveal NFC capability or obtain
 * an adapter in the hooked app:
 *   1. ContextImpl.getSystemService("nfc")       -> null
 *   2. NfcAdapter static factories               -> null
 *   3. NfcManager.getDefaultAdapter()            -> null
 *   4. PackageManager.hasSystemFeature(*nfc*)    -> false
 *   5. PackageManager.getSystemAvailableFeatures -> NFC features removed
 *   6. JSAPI enableNFC                           -> {success:false}
 *   7. JSAPI getNFCState                         -> {support:{NFC:false},available:{NFC:false}}
 *
 * Items 6 and 7 are the mini-program JSAPI layer. The Alipay "碰一下" container
 * (NPassPorter) derives clientSupport.nfcSupported from enableNFC, and the
 * 希望智签 plugin derives phoneContext from getNFCState. Neither goes through
 * the Android-layer hooks above, so they previously leaked support.NFC=true.
 */
public class NfcHook extends XposedModule {

    private static final String TAG = "NfcHider";

    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        String pkg = param.getPackageName();
        Log.i(TAG, "Hooking NFC for: " + pkg);

        hookGetSystemService(param);
        hookNfcAdapter();
        hookNfcManager();
        hookPackageManager(param);
        if ("com.eg.android.AlipayGphone".equals(pkg)) {
            hookNfcJsapi(param);
        }

        Log.i(TAG, "Hooks installed for: " + pkg);
    }

    private void hookGetSystemService(PackageLoadedParam param) {
        try {
            Class<?> cls = param.getDefaultClassLoader().loadClass("android.app.ContextImpl");
            for (Method m : cls.getDeclaredMethods()) {
                if (!m.getName().equals("getSystemService")) continue;
                Class<?>[] ps = m.getParameterTypes();
                if (ps.length != 1 || ps[0] != String.class) continue;
                hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                    Object arg = chain.getArg(0);
                    if (arg instanceof String && "nfc".equalsIgnoreCase((String) arg)) {
                        Log.i(TAG, "Blocked getSystemService(nfc)");
                        return null;
                    }
                    return chain.proceed();
                });
            }
        } catch (Throwable t) {
            Log.w(TAG, "hookGetSystemService failed: " + t);
        }
    }

    private void hookNfcAdapter() {
        try {
            for (Method m : NfcAdapter.class.getDeclaredMethods()) {
                if (!m.getReturnType().equals(NfcAdapter.class)) continue;
                if (!Modifier.isStatic(m.getModifiers())) continue;
                hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                    Log.i(TAG, "Blocked NfcAdapter." + chain.getExecutable().getName());
                    return null;
                });
            }
        } catch (Throwable t) {
            Log.w(TAG, "hookNfcAdapter failed: " + t);
        }
    }

    private void hookNfcManager() {
        try {
            for (Method m : NfcManager.class.getDeclaredMethods()) {
                if (!m.getReturnType().equals(NfcAdapter.class)) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (Modifier.isStatic(m.getModifiers())) continue;
                hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                    Log.i(TAG, "Blocked NfcManager." + chain.getExecutable().getName());
                    return null;
                });
            }
        } catch (Throwable t) {
            Log.w(TAG, "hookNfcManager failed: " + t);
        }
    }

    private void hookPackageManager(PackageLoadedParam param) {
        try {
            Class<?> pmClass = param.getDefaultClassLoader()
                    .loadClass("android.app.ApplicationPackageManager");
            for (Method m : pmClass.getDeclaredMethods()) {
                String name = m.getName();
                if (name.equals("hasSystemFeature")) {
                    hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                        Object arg0 = chain.getArg(0);
                        if (arg0 instanceof String
                                && ((String) arg0).toLowerCase().contains("nfc")) {
                            Log.i(TAG, "Blocked hasSystemFeature(" + arg0 + ")");
                            return false;
                        }
                        return chain.proceed();
                    });
                } else if (name.equals("getSystemAvailableFeatures")
                        && m.getParameterTypes().length == 0) {
                    hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain ->
                            stripNfcFeatures(chain.proceed()));
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "hookPackageManager failed: " + t);
        }
    }

    /**
     * Hook the mini-program JSAPI layer exposed by Alipay's Ariver NFC bridge.
     *
     * enableNFC(ApiContext, BridgeCallback) is what the "碰一下" NPassPorter
     * container calls to compute clientSupport.nfcSupported: a callback with
     * success=true becomes "SUPPORT". getNFCState(ApiContext, JSONObject,
     * BridgeCallback) is what the 希望智签 plugin calls for support.NFC /
     * available.NFC. Both bypass the Android-layer hooks above.
     *
     * We resolve the class and the response/callback types by reflection so the
     * module compiles without any Alipay/fastjson compile dependency.
     */
    private void hookNfcJsapi(PackageLoadedParam param) {
        final String bridgeClass = "com.alibaba.ariver.commonability.nfc.jsapi.NFCBridgeExtension";
        final String callbackClass = "com.alibaba.ariver.engine.api.bridge.extension.BridgeCallback";
        try {
            ClassLoader cl = param.getDefaultClassLoader();
            Class<?> bridge = cl.loadClass(bridgeClass);
            final Class<?> callback = cl.loadClass(callbackClass);

            // Resolve the exact response type from BridgeCallback.sendJSONResponse
            // itself. In Alipay this is com.alibaba.fastjson.JSONObject, but taking
            // it from the callback signature avoids guessing the class name.
            final Class<?> jsonType;
            final java.lang.reflect.Method sendJson;
            {
                java.lang.reflect.Method candidate = null;
                for (java.lang.reflect.Method mm : callback.getMethods()) {
                    if ("sendJSONResponse".equals(mm.getName())) {
                        Class<?>[] mp = mm.getParameterTypes();
                        if (mp.length == 1) { candidate = mm; break; }
                    }
                }
                if (candidate == null) {
                    Log.w(TAG, "sendJSONResponse(JSONObject) not found, JSAPI hook may not work");
                    return;
                }
                sendJson = candidate;
                jsonType = candidate.getParameterTypes()[0];
            }

            int hooked = 0;
            for (Method m : bridge.getDeclaredMethods()) {
                String name = m.getName();
                Class<?>[] ps = m.getParameterTypes();

                if ("enableNFC".equals(name) && ps.length == 2 && ps[1] == callback) {
                    hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                        Object cb = chain.getArg(1);
                        Log.i(TAG, "Blocked JSAPI enableNFC");
                        try {
                            Object resp = buildEnableNfcResponse(jsonType, false);
                            if (resp != null) sendJson.invoke(cb, resp);
                        } catch (Throwable t) {
                            Log.w(TAG, "enableNFC callback failed: " + t);
                        }
                        return null;
                    });
                    hooked++;
                } else if ("getNFCState".equals(name) && ps.length == 3 && ps[2] == callback) {
                    hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                        Object cb = chain.getArg(2);
                        Log.i(TAG, "Blocked JSAPI getNFCState");
                        try {
                            Object resp = buildGetNfcStateResponse(jsonType);
                            if (resp != null) sendJson.invoke(cb, resp);
                        } catch (Throwable t) {
                            Log.w(TAG, "getNFCState callback failed: " + t);
                        }
                        return null;
                    });
                    hooked++;
                }
            }
            Log.i(TAG, "NFC JSAPI hooks installed: " + hooked);
        } catch (Throwable t) {
            Log.w(TAG, "hookNfcJsapi failed: " + t);
        }
    }

    /** Build a fastjson JSONObject for {success:false, errorCode:...}. */
    private static Object buildEnableNfcResponse(Class<?> jsonObjectClass, boolean success) {
        if (jsonObjectClass == null) return null;
        try {
            Object obj = jsonObjectClass.newInstance();
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(obj, "success", success);
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(obj, "errorCode", "NFC_NOT_SUPPORTED");
            return obj;
        } catch (Throwable t) {
            Log.w(TAG, "buildEnableNfcResponse failed: " + t);
            return null;
        }
    }

    /** Build a fastjson JSONObject for {support:{NFC:false},available:{NFC:false}}. */
    private static Object buildGetNfcStateResponse(Class<?> jsonObjectClass) {
        if (jsonObjectClass == null) return null;
        try {
            Object support = jsonObjectClass.newInstance();
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(support, "NFC", Boolean.FALSE);
            Object available = jsonObjectClass.newInstance();
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(available, "NFC", Boolean.FALSE);
            Object obj = jsonObjectClass.newInstance();
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(obj, "support", support);
            jsonObjectClass.getMethod("put", String.class, Object.class)
                    .invoke(obj, "available", available);
            return obj;
        } catch (Throwable t) {
            Log.w(TAG, "buildGetNfcStateResponse failed: " + t);
            return null;
        }
    }

    private static Object stripNfcFeatures(Object result) {
        if (!(result instanceof FeatureInfo[])) return result;
        FeatureInfo[] in = (FeatureInfo[]) result;
        List<FeatureInfo> out = new ArrayList<>();
        for (FeatureInfo fi : in) {
            if (fi == null) continue;
            if (fi.name != null && fi.name.toLowerCase().contains("nfc")) continue;
            out.add(fi);
        }
        return out.toArray(new FeatureInfo[0]);
    }
}
