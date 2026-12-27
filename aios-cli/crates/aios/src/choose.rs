//! `aios fix` in the user's own words (spec 2026-12-27 §7): the local model names one of the
//! repairs that are possible now, or none. Whoever asked still has to say yes to it.

use aios_ask::NoPick;
use aios_fix::Offer;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const NONE: &str = "none";

/// The offer that repairs `problem`, if there is one. A change of the wording needs the picking
/// test (spec §7).
pub fn choose<'a>(
    socket: &Path,
    problem: &str,
    offers: &'a [Offer],
    patience: Duration,
) -> Result<Option<&'a Offer>, NoPick> {
    let names: Vec<String> = offers.iter().map(|o| o.repair.words()).collect();
    let list: Vec<String> = offers
        .iter()
        .zip(&names)
        .map(|(offer, name)| format!("\n{name}: {}", offer.hint))
        .collect();
    let system = format!(
        "The user describes a problem with the computer. Below are the only repairs that are \
         possible now. Name the one that repairs this problem, or \"none\". Say \"none\" whenever \
         no repair in the list is about the thing the user names: a wrong repair is worse than \
         none. You only pick; you do not answer.\n{}\n{NONE}: no repair in this list is about it",
        list.concat()
    );
    let choices: Vec<&str> = names.iter().map(String::as_str).chain([NONE]).collect();
    let schema = json!({
        "type": "object",
        "properties": { "repair": { "type": "string", "enum": choices } },
        "required": ["repair"],
    });
    let choice = aios_ask::choose(socket, &system, problem, &schema, patience)?;
    let name = choice["repair"].as_str();
    if name == Some(NONE) {
        return Ok(None);
    }
    let at = names.iter().position(|n| Some(n.as_str()) == name);
    at.map(|at| Some(&offers[at]))
        .ok_or_else(aios_ask::not_understood)
}
