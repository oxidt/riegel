use topcoat::{
    Result,
    context::Cx,
    router::page,
    view::{View, view},
};

use super::{Meta, shell};

#[page("/legal-notice")]
pub async fn page(cx: &Cx) -> Result<impl View> {
    let address = std::env::var("SITE_OPERATOR_ADDRESS")
        .ok()
        .filter(|s| !s.trim().is_empty());
    Ok(view! {
        shell(
            meta: Meta::new(
                "Impressum",
                "Operator and contact information for the Riegel website.",
                "/legal-notice",
            ),
            <article class="wrap legal prose">
                <h1>"Impressum"</h1>
                <h2>"Website operator"</h2>
                <p>
                    "Hauke Jung operates this website and is responsible for its editorial content. Information under "
                    <a href="https://www.gesetze-im-internet.de/ddg/__5.html">
                        "§ 5 DDG"
                    </a>
                    "."
                </p>
                <address>
                    <strong>"Hauke Jung"</strong>
                    <br>
                    if let Some(address) = address {
                        (address)
                    } else {
                        <a href="https://oxidt.com/legal-notice">
                            "Postal address at OXIDT"
                        </a>
                    }
                    <br>
                    <a href="mailto:info@haukejung.de">"info@haukejung.de"</a>
                </address>
                <h2>"Contact"</h2>
                <p>
                    "For questions about this site, use the email address above. To report a security issue privately, follow the "
                    <a href="https://github.com/oxidt/riegel/blob/main/SECURITY.md">
                        "security policy"
                    </a>
                    ". Please keep passwords, vault files and recovery keys out of messages."
                </p>
                <p><a href="/privacy-policy">"How this site handles your data"</a></p>
            </article>
        )
    })
}
