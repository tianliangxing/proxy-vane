// App bundle pattern helper behind the Choose App panel (AppRulePattern.swift).
// Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

// patterns for a picked app
t("bundle id and path", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Example.app") == ["com.example.App", "/Applications/Example.app/*"])
t("no bundle id keeps the path", AppRulePattern.patterns(bundleId: nil, path: "/Applications/Example.app") == ["/Applications/Example.app/*"])
t("bad bundle id is skipped", AppRulePattern.patterns(bundleId: "com.ex;ample", path: "/Applications/Example.app") == ["/Applications/Example.app/*"])
t("a separator in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Ex;ample.app") == ["com.example.App"])
t("a comma in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/Ex,ample.app") == ["com.example.App"])
t("a wildcard in the path is skipped", AppRulePattern.patterns(bundleId: "com.example.App", path: "/Applications/*.app") == ["com.example.App"])
t("helpers covered only with the path", AppRulePattern.coversHelpers(["a", "/A.app/*"]) && !AppRulePattern.coversHelpers(["a"]) && !AppRulePattern.coversHelpers([]))
t("only bundles", AppRulePattern.patterns(bundleId: nil, path: "/usr/bin/curl").isEmpty)
t("a space in the path is fine", AppRulePattern.patterns(bundleId: nil, path: "/Applications/Google Chrome.app") == ["/Applications/Google Chrome.app/*"])
t("a real app has its path", AppRulePattern.patterns(for: URL(fileURLWithPath: "/System/Applications/Calculator.app")).last == "/System/Applications/Calculator.app/*")
t("a real app", !AppRulePattern.patterns(for: URL(fileURLWithPath: "/System/Applications/Calculator.app")).isEmpty)
t("a file is not an app", AppRulePattern.patterns(for: URL(fileURLWithPath: "/usr/bin/curl")).isEmpty)

// merging into the rule
t("star is replaced", AppRulePattern.merge(["a", "/A.app/*"], into: "*") == "a; /A.app/*")
t("empty is replaced", AppRulePattern.merge(["a"], into: "") == "a")
t("existing patterns stay", AppRulePattern.merge(["b"], into: "curl; a") == "curl; a; b")
t("no duplicates, any case", AppRulePattern.merge(["COM.Example.app"], into: "com.example.app") == "com.example.app")
t("separators are normalised", AppRulePattern.merge(["b"], into: "a,  c;;") == "a; c; b")
t("nothing to add keeps star", AppRulePattern.merge([], into: "*") == "*")
t("display name", AppRulePattern.displayName(of: URL(fileURLWithPath: "/Applications/Google Chrome.app")) == "Google Chrome")

if fails == 0 { print("app input tests: ALL PASS") } else { print("\(fails) failure(s)"); exit(1) }
