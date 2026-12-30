package io.github.shuangxingtian.proxyvane.ui;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;

final class Links {
    static final String WEBSITE = "https://github.com/ShuangxingTian/proxy-vane/";
    static final String GITHUB = "https://github.com/ShuangxingTian/proxy-vane";
    static final String PRIVACY_POLICY = "https://github.com/ShuangxingTian/proxy-vane/privacy/";

    private Links() {
    }

    static void open(Context context, String url) {
        context.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
    }
}
