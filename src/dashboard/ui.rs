pub const HTML: &str = include_str!("ui.html");
pub const LOGIN_HTML: &str = include_str!("login.html");

#[cfg(test)]
mod tests {
    use super::*;
    const SITE_HTML: &str = include_str!("../../docs/index.html");

    #[test]
    fn favicon_background_is_transparent_and_shared() {
        let favicon = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 4 L26 8 V16 C26 22 21 27 16 29 C11 27 6 22 6 16 V8 Z' fill='none' stroke='%2358a6ff' stroke-width='2'/%3E%3Ctext x='16' y='20' text-anchor='middle' font-family='monospace' font-size='12' font-weight='700' fill='%2358a6ff'%3EP%3C/text%3E%3C/svg%3E";
        for html in [SITE_HTML, HTML, LOGIN_HTML] {
            assert!(
                html.contains(favicon),
                "surface is missing the shared favicon"
            );
            assert!(
                !html.contains("%3Crect"),
                "favicon must not paint a background rect"
            );
        }
        assert!(
            HTML.contains("Plan comparison"),
            "dashboard must expose the plan comparison panel"
        );
        for tier in ["Community", "Team", "Enterprise"] {
            assert!(
                HTML.contains(tier),
                "comparison panel must list tier {tier}"
            );
        }
        assert!(
            HTML.contains("automated PR remediation"),
            "comparison panel must claim automated PR remediation for Enterprise"
        );
    }
}
