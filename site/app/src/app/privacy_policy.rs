use topcoat::{
    Result,
    context::Cx,
    router::page,
    view::{View, view},
};

use super::{Meta, shell};

#[page("/privacy-policy")]
pub async fn page(cx: &Cx) -> Result<impl View> {
    Ok(view! {
        shell(
            meta: Meta::new(
                "Privacy",
                "How the Riegel website handles visits, documentation searches and email.",
                "/privacy-policy",
            ),
            <article class="wrap legal prose">
                <h1>"Website privacy"</h1>
                <p>
                    "Hauke Jung is responsible for this website. You can reach him at "
                    <a href="mailto:info@haukejung.de">"info@haukejung.de"</a>
                    " or by post at the address in the "
                    <a href="/legal-notice">"Impressum"</a>
                    "."
                </p>
                <p>
                    "This site publishes documentation and examples. It has no access to your vault. For details about the app and optional sync, see the "
                    <a href="/docs/security">"security model"</a>
                    "."
                </p>
                <h2>"When you visit"</h2>
                <p>
                    "The site runs on a server hosted by Contabo GmbH. To deliver pages and protect the service, the server processes your IP address, the requested URL, the time of the request and browser headers. The site serves fonts, images and scripts itself. It uses no advertising, analytics or tracking cookies."
                </p>
                <p>
                    "When you type in search, the site sends your query to this server to find matching documentation and changelog entries. Search terms are processed in memory. We keep no search history. Please leave credentials out of searches."
                </p>
                <p>
                    "We process requests for the duration of the connection. We do not keep a visitor database. Operational error logs rotate as they reach their size limits. If an incident requires investigation, we keep the relevant records only until we resolve it."
                </p>
                <p>
                    "The legal basis is our legitimate interest in providing a working, secure website under Article 6(1)(f) of the GDPR. We do not use automated decision-making or profiling."
                </p>
                <h2>"Links and email"</h2>
                <p>
                    "Following a link to another site such as GitHub sends a request to that provider. Its privacy policy applies there."
                </p>
                <p>
                    "If you email us, we and our email provider process your address and message to answer you. Our legitimate interest in handling enquiries is the basis under Article 6(1)(f) of the GDPR. We keep correspondence until the matter is resolved, unless a legal retention duty applies."
                </p>
                <h2>"Your rights"</h2>
                <p>
                    "You can request access, correction, erasure or restriction of processing, and data portability where applicable. You may object to processing based on legitimate interests for reasons relating to your situation. Use the contact details above to exercise your rights."
                </p>
                <p>
                    "You may also complain to a data protection authority, including the "
                    <a href="https://www.lda.bayern.de/">
                        "Bavarian Data Protection Authority"
                    </a>
                    "."
                </p>
            </article>
        )
    })
}
