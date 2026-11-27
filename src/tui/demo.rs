use super::{App, DataPage, Editor, Operation, PAGE_SIZE, Response, Section};
use serde_json::{Value, json};

const JOB: &str = "demo-1842";
const SPL: &str = "index=payments level=error | table _time host status _raw";

pub(super) fn seed(app: &mut App) {
    app.namespace = Some("nobody/search".into());
    app.query = Editor::new(SPL);
    app.earliest = Editor::new("-1h");
    app.job = Some(JOB.into());
    app.job_state = "DONE".into();
    app.data = Some(events(0));
}

pub(super) fn perform(operation: Operation) -> super::Result<Response> {
    Ok(match operation {
        Operation::Submit { .. } => Response::Submitted(JOB.into()),
        Operation::Read { offset, .. } => Response::Job {
            state: "DONE".into(),
            data: Some(events(offset)),
        },
        Operation::List {
            section: Section::Jobs,
            offset,
        } => Response::Listing(DataPage {
            rows: vec![
                json!({"sid": JOB, "dispatchState": "DONE", "resultCount": 48, "search": SPL}),
            ],
            offset,
            total: Some(1),
            ..DataPage::default()
        }),
        Operation::List { offset, .. } => Response::Listing(DataPage {
            rows: vec![
                json!({"name": "Payment service errors", "search": SPL, "dispatch.earliest_time": "-1h", "dispatch.latest_time": "now"}),
            ],
            offset,
            total: Some(1),
            ..DataPage::default()
        }),
        Operation::Connect => unreachable!("demo does not connect"),
    })
}

fn events(offset: u64) -> DataPage {
    let end = (offset + u64::from(PAGE_SIZE)).min(48);
    let rows = (offset..end).map(|i| {
        let service = ["checkout", "ledger", "gateway", "billing"][i as usize % 4];
        let message = ["Upstream request timed out", "Connection pool exhausted", "Payment provider unavailable", "Retry budget exhausted"][i as usize % 4];
        json!({
            "_time": format!("2026-11-27 14:{:02}:{:02}", 57 - i, 58 - i),
            "host": format!("{service}-{:02}", i % 4 + 1),
            "status": if i % 2 == 0 { 504 } else { 503 },
            "_raw": format!("{message} | service={service} route=/v1/payments trace_id=demo-{i:04}"),
            "source": "payments/production",
            "sourcetype": "app:json",
        })
    }).collect::<Vec<Value>>();
    DataPage {
        rows,
        offset,
        next: (end < 48).then_some(end),
        total: Some(48),
        truncated: false,
    }
}
