package io.github.shuangxingtian.proxyvane.ui;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.core.content.ContextCompat;
import androidx.core.view.ViewCompat;

import com.google.android.material.button.MaterialButtonToggleGroup;
import io.github.shuangxingtian.proxyvane.R;
import io.github.shuangxingtian.proxyvane.model.AppConfig;
import io.github.shuangxingtian.proxyvane.model.ProxyConfig;
import io.github.shuangxingtian.proxyvane.model.ProxyFallbackPolicy;
import io.github.shuangxingtian.proxyvane.model.ProxyRule;
import io.github.shuangxingtian.proxyvane.model.RuleAction;

import java.util.ArrayList;
import java.util.List;

public final class RulesFragment extends EditableListFragment<ProxyRule> {
    @Override
    int titleRes() {
        return R.string.rules_title;
    }

    @Override
    int emptyRes() {
        return R.string.rules_empty;
    }

    @Override
    int footerRes() {
        return R.string.rules_footer;
    }

    @Override
    List<ProxyRule> items(AppConfig config) {
        return config.rules;
    }

    @Override
    void bind(ProxyRule rule, int position, TextView title, TextView subtitle, TextView badge) {
        Context context = requireContext();
        if (!rule.name.isEmpty()) {
            title.setText(rule.name);
        } else {
            title.setText(rule.hosts.isEmpty() ? getString(R.string.rule_all_traffic) : rule.hosts);
        }
        List<String> details = new ArrayList<>();
        details.add(rule.ports.isEmpty() ? getString(R.string.rule_any_port) : rule.ports);
        details.add(Labels.protocol(context, rule.protocol));
        if (rule.action == RuleAction.PROXY) {
            details.add(getString(R.string.rule_proxy, proxyName(rule.proxyId)));
        }
        subtitle.setText(String.join(" · ", details));

        int fgRes;
        int bgRes;
        if (rule.action == RuleAction.PROXY) {
            fgRes = R.color.pill_proxy_fg;
            bgRes = R.color.pill_proxy_bg;
        } else if (rule.action == RuleAction.BLOCK) {
            fgRes = R.color.pill_block_fg;
            bgRes = R.color.pill_block_bg;
        } else {
            fgRes = R.color.pill_direct_fg;
            bgRes = R.color.pill_direct_bg;
        }
        badge.setText(Labels.action(context, rule.action));
        badge.setTextColor(ContextCompat.getColor(context, fgRes));
        ViewCompat.setBackgroundTintList(badge, ColorStateList.valueOf(ContextCompat.getColor(context, bgRes)));
        badge.setVisibility(View.VISIBLE);

        float alpha = rule.enabled ? 1f : 0.45f;
        title.setAlpha(alpha);
        subtitle.setAlpha(alpha);
        badge.setAlpha(alpha);
    }

    private String proxyName(String proxyId) {
        AppConfig config = store().config();
        if (proxyId != null) {
            ProxyConfig exact = config.proxy(proxyId);
            return exact == null ? getString(R.string.missing_proxy) : exact.displayName();
        }
        ProxyConfig def = config.defaultProxy();
        return def == null ? getString(R.string.no_proxy) : def.displayName();
    }

    @Override
    void open(ProxyRule rule) {
        Intent intent = new Intent(requireContext(), RuleEditorActivity.class);
        if (rule != null) {
            intent.putExtra(EditorActivity.EXTRA_ID, rule.id);
        }
        startActivity(intent);
    }

    @Override
    View header(LayoutInflater inflater, ViewGroup parent) {
        View header = inflater.inflate(R.layout.header_default_action, parent, false);
        MaterialButtonToggleGroup group = header.findViewById(R.id.default_action);
        Toggles.fill(group, Labels.actions(requireContext()), store().config().defaultAction.ordinal(),
                index -> {
                    int current = store().config().defaultAction.ordinal();
                    if (current != index && !store().update(config -> config.defaultAction = RuleAction.values()[index])) {
                        group.check(group.getChildAt(current).getId());
                    }
                });
        MaterialButtonToggleGroup fallbackGroup = header.findViewById(R.id.fallback_policy);
        Toggles.fill(fallbackGroup, Labels.fallbackPolicies(requireContext()),
                store().config().proxyFallbackPolicy.ordinal(),
                index -> {
                    int current = store().config().proxyFallbackPolicy.ordinal();
                    if (current != index && !store().update(config -> config.proxyFallbackPolicy = ProxyFallbackPolicy.values()[index])) {
                        fallbackGroup.check(fallbackGroup.getChildAt(current).getId());
                    }
                });
        return header;
    }
}
