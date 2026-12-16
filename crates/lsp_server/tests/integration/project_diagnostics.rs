//! Indexed project diagnostics do not belong to editor tabs.
use super::harness::{next_id, read_message, read_response, send_message, spawn_server};
use serde_json::{json, Value};

#[test]
fn project_diagnostics_survive_tabs_and_closure_until_file_removal() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let broken = root.join("broken.sysml");
    let other = root.join("other.kerml");
    let broken_source = "package Broken { } }";
    let other_source = "package Other { class Kept; }";
    std::fs::write(&broken, broken_source).unwrap();
    std::fs::write(&other, other_source).unwrap();
    let uri = |path| {
        sysml_query::source::normalize_uri(&url::Url::from_file_path(path).unwrap()).to_string()
    };
    let broken_uri = uri(&broken);
    let other_uri = uri(&other);
    let mut server = spawn_server();
    let mut stdin = server.stdin.take().unwrap();
    let mut stdout = server.stdout.take().unwrap();
    let id = next_id();
    send_message(&mut stdin, &json!({"jsonrpc":"2.0", "id":id, "method":"initialize", "params":{
        "processId":null, "rootUri":url::Url::from_directory_path(&root).unwrap(), "capabilities":{}
    }}).to_string());
    read_response(&mut stdout, id).unwrap();
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"initialized", "params":{}}).to_string(),
    );
    let initial = loop {
        let message: Value =
            serde_json::from_str(&read_message(&mut stdout).expect("initial diagnostics")).unwrap();
        if message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == broken_uri
        {
            let diagnostics = message["params"]["diagnostics"].as_array().unwrap().clone();
            assert!(
                !diagnostics.is_empty(),
                "indexed unopened sources must be diagnosed"
            );
            break diagnostics;
        }
    };
    for (uri, text, language) in [
        (&broken_uri, broken_source, "sysml"),
        (&other_uri, other_source, "kerml"),
    ] {
        send_message(
            &mut stdin,
            &json!({"jsonrpc":"2.0", "method":"textDocument/didOpen", "params":{
                "textDocument":{"uri":uri, "languageId":language, "version":1, "text":text}
            }})
            .to_string(),
        );
    }
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"textDocument/didClose", "params":{
            "textDocument":{"uri":broken_uri}
        }})
        .to_string(),
    );
    let id = next_id();
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "id":id, "method":"workspace/symbol", "params":{"query":"Kept"}})
            .to_string(),
    );
    loop {
        let message: Value =
            serde_json::from_str(&read_message(&mut stdout).expect("tab-change barrier")).unwrap();
        if message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == broken_uri
        {
            assert_eq!(
                message["params"]["diagnostics"],
                json!(initial),
                "tabs must not change project diagnostics"
            );
        }
        if message["id"] == id {
            assert!(message["result"]
                .as_array()
                .unwrap()
                .iter()
                .any(|symbol| symbol["name"] == "Kept"));
            break;
        }
    }
    std::fs::remove_file(&broken).unwrap();
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"workspace/didChangeWatchedFiles", "params":{
            "changes":[{"uri":broken_uri,"type":3}]
        }})
        .to_string(),
    );
    loop {
        let message: Value = serde_json::from_str(
            &read_message(&mut stdout).expect("deleted-source diagnostic clear"),
        )
        .unwrap();
        if message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == broken_uri
        {
            // The `workspace/symbol` barrier above does not order the republish triggered by
            // `didClose`: the server handles them concurrently, so that republish can still
            // arrive here, ahead of the clear. It must carry the unchanged project diagnostics.
            if message["params"]["diagnostics"] == json!([]) {
                break;
            }
            assert_eq!(
                message["params"]["diagnostics"],
                json!(initial),
                "only the unchanged project diagnostics may precede the clear"
            );
        }
    }
}

#[test]
fn warm_fanout_skips_unchanged_background_sources_but_publishes_edits_changes_and_clears() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let clean = root.join("clean.sysml");
    let broken = root.join("broken.sysml");
    let edited = root.join("edited.sysml");
    let edited_source = "package Edited { part def Q; }";
    std::fs::write(&clean, "package Clean { part def P; }").unwrap();
    std::fs::write(&broken, "package Broken { } }").unwrap();
    std::fs::write(&edited, edited_source).unwrap();
    let uri = |path| {
        sysml_query::source::normalize_uri(&url::Url::from_file_path(path).unwrap()).to_string()
    };
    let (clean_uri, broken_uri, edited_uri) = (uri(&clean), uri(&broken), uri(&edited));
    let mut server = spawn_server();
    let mut stdin = server.stdin.take().unwrap();
    let mut stdout = server.stdout.take().unwrap();
    // Collects `uri -> diagnostics` publications until the sweep that published `until` is
    // announced.
    let collect = |stdout: &mut std::process::ChildStdout, until: &dyn Fn(&Value) -> bool| {
        let mut published = std::collections::BTreeMap::<String, Value>::new();
        let mut seen = false;
        loop {
            let message: Value =
                serde_json::from_str(&read_message(stdout).expect("fanout")).unwrap();
            if message["method"] == "textDocument/publishDiagnostics" {
                seen |= until(&message["params"]);
                published.insert(
                    message["params"]["uri"].as_str().unwrap().to_owned(),
                    message["params"]["diagnostics"].clone(),
                );
            }
            if seen && message["method"] == "spec42/publicationChanged" {
                return published;
            }
        }
    };
    let id = next_id();
    send_message(&mut stdin, &json!({"jsonrpc":"2.0", "id":id, "method":"initialize", "params":{
        "processId":null, "rootUri":url::Url::from_directory_path(&root).unwrap(), "capabilities":{}
    }}).to_string());
    read_response(&mut stdout, id).unwrap();
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"initialized", "params":{}}).to_string(),
    );
    let cold = collect(&mut stdout, &|params| params["uri"] == clean_uri);
    assert_eq!(
        cold[&clean_uri],
        json!([]),
        "cold start publishes clean sources"
    );

    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"textDocument/didOpen", "params":{
            "textDocument":{"uri":edited_uri, "languageId":"sysml", "version":1, "text":edited_source}
        }})
        .to_string(),
    );
    let edit = |stdin: &mut std::process::ChildStdin,
                stdout: &mut std::process::ChildStdout,
                version: i32,
                text: &str| {
        send_message(
            stdin,
            &json!({"jsonrpc":"2.0", "method":"textDocument/didChange", "params":{
                "textDocument":{"uri":edited_uri, "version":version},
                "contentChanges":[{"text":text}]
            }})
            .to_string(),
        );
        collect(stdout, &|params| {
            params["uri"] == edited_uri && params["version"] == version
        })
    };
    let warm = edit(
        &mut stdin,
        &mut stdout,
        2,
        "package Edited { part q : Missing; }",
    );
    assert!(!warm[&edited_uri].as_array().unwrap().is_empty());
    assert!(
        !warm.contains_key(&clean_uri),
        "unchanged background sources are not republished"
    );
    let warm = edit(&mut stdin, &mut stdout, 3, edited_source);
    assert_eq!(
        warm.get(&edited_uri),
        Some(&json!([])),
        "an edited document is always published"
    );
    assert!(!warm.contains_key(&clean_uri));

    std::fs::write(&broken, "package Broken { }").unwrap();
    send_message(
        &mut stdin,
        &json!({"jsonrpc":"2.0", "method":"workspace/didChangeWatchedFiles", "params":{
            "changes":[{"uri":broken_uri,"type":2}]
        }})
        .to_string(),
    );
    let fixed = collect(&mut stdout, &|params| {
        params["uri"] == broken_uri && params["diagnostics"] == json!([])
    });
    assert!(!fixed.contains_key(&clean_uri));
    let warm = edit(&mut stdin, &mut stdout, 4, "package Edited { part def R; }");
    assert_eq!(warm.get(&edited_uri), Some(&json!([])));
    assert!(!warm.contains_key(&clean_uri));
    assert!(
        !warm.contains_key(&broken_uri),
        "unchanged background diagnostics are not republished"
    );
}
