mod doc;

use topcoat::{
    Result,
    context::Cx,
    router::{error::redirect, route},
};

use super::content;

/// `/docs` opens the first guide.
#[route(GET)]
async fn docs_index(cx: &Cx) -> Result<&'static str> {
    Err(redirect(format!("/docs/{}", content(cx).docs[0].slug)).into())
}
