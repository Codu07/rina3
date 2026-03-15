use super::traits::{Tool, ToolResult};
use crate::security::policy::ToolOperation;
use crate::security::SecurityPolicy;
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TodoStatus {
    Open,
    InProgress,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TodoItem {
    id: String,
    notes: String,
    status: TodoStatus,
}

#[derive(Debug, Default)]
struct TodoState {
    next_id: u64,
    items: Vec<TodoItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct CreateTodoItemInput {
    notes: String,
    #[serde(default)]
    status: Option<TodoStatus>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct UpdateTodoItemInput {
    id: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    status: Option<TodoStatus>,
}

pub struct TodoTool {
    security: Arc<SecurityPolicy>,
    state: Arc<Mutex<TodoState>>,
}

impl TodoTool {
    pub fn new(security: Arc<SecurityPolicy>) -> Self {
        Self {
            security,
            state: Arc::new(Mutex::new(TodoState::default())),
        }
    }

    fn list_payload(items: &[TodoItem]) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(&json!({ "items": items }))?)
    }
}

#[async_trait]
impl Tool for TodoTool {
    fn name(&self) -> &str {
        "todo"
    }

    fn description(&self) -> &str {
        "Manage a lightweight in-conversation todo list for the current agent session. \
         Actions: create, update, list, clear. create and update support batch items and both return the full current todo list."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["create", "update", "list", "clear"],
                    "description": "Action to perform."
                },
                "items": {
                    "type": "array",
                    "description": "For create: items with notes and optional status. For update: items with id and at least one of notes or status.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "notes": { "type": "string" },
                            "status": { "type": "string", "enum": ["open", "in_progress", "done"] }
                        }
                    }
                }
            },
            "required": ["action"],
            "additionalProperties": false
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        let action = args
            .get("action")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("Missing 'action' parameter"))?;

        match action {
            "list" => {
                let state = self.state.lock();
                Ok(ToolResult {
                    success: true,
                    output: Self::list_payload(&state.items)?,
                    error: None,
                })
            }
            "clear" => {
                if let Err(error) = self
                    .security
                    .enforce_tool_operation(ToolOperation::Act, "todo")
                {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(error),
                    });
                }

                let mut state = self.state.lock();
                state.items.clear();

                Ok(ToolResult {
                    success: true,
                    output: Self::list_payload(&state.items)?,
                    error: None,
                })
            }
            "create" => {
                if let Err(error) = self
                    .security
                    .enforce_tool_operation(ToolOperation::Act, "todo")
                {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(error),
                    });
                }

                let raw_items = args.get("items").cloned().ok_or_else(|| {
                    anyhow::anyhow!("Missing 'items' parameter for create action")
                })?;
                let parsed: Vec<CreateTodoItemInput> = serde_json::from_value(raw_items)?;
                if parsed.is_empty() {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some("Create action requires at least one item".to_string()),
                    });
                }

                let mut state = self.state.lock();
                for item in parsed {
                    if item.notes.trim().is_empty() {
                        return Ok(ToolResult {
                            success: false,
                            output: String::new(),
                            error: Some("Create items require non-empty 'notes'".to_string()),
                        });
                    }

                    state.next_id += 1;
                    let id = format!("todo_{}", state.next_id);
                    state.items.push(TodoItem {
                        id,
                        notes: item.notes,
                        status: item.status.unwrap_or(TodoStatus::Open),
                    });
                }

                Ok(ToolResult {
                    success: true,
                    output: Self::list_payload(&state.items)?,
                    error: None,
                })
            }
            "update" => {
                if let Err(error) = self
                    .security
                    .enforce_tool_operation(ToolOperation::Act, "todo")
                {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(error),
                    });
                }

                let raw_items = args.get("items").cloned().ok_or_else(|| {
                    anyhow::anyhow!("Missing 'items' parameter for update action")
                })?;
                let parsed: Vec<UpdateTodoItemInput> = serde_json::from_value(raw_items)?;
                if parsed.is_empty() {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some("Update action requires at least one item".to_string()),
                    });
                }

                let mut state = self.state.lock();

                for item in &parsed {
                    if item.id.trim().is_empty() {
                        return Ok(ToolResult {
                            success: false,
                            output: String::new(),
                            error: Some("Update items require non-empty 'id'".to_string()),
                        });
                    }
                    if item.notes.is_none() && item.status.is_none() {
                        return Ok(ToolResult {
                            success: false,
                            output: String::new(),
                            error: Some(format!(
                                "Update item '{}' must include at least one of 'notes' or 'status'",
                                item.id
                            )),
                        });
                    }
                    if !state.items.iter().any(|existing| existing.id == item.id) {
                        return Ok(ToolResult {
                            success: false,
                            output: String::new(),
                            error: Some(format!("Todo item '{}' not found", item.id)),
                        });
                    }
                }

                for item in parsed {
                    if let Some(existing) = state.items.iter_mut().find(|todo| todo.id == item.id) {
                        if let Some(notes) = item.notes {
                            existing.notes = notes;
                        }
                        if let Some(status) = item.status {
                            existing.status = status;
                        }
                    }
                }

                Ok(ToolResult {
                    success: true,
                    output: Self::list_payload(&state.items)?,
                    error: None,
                })
            }
            other => Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some(format!(
                    "Unknown action '{other}'. Use create, update, list, or clear."
                )),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{AutonomyLevel, SecurityPolicy};

    fn test_security() -> Arc<SecurityPolicy> {
        Arc::new(SecurityPolicy::default())
    }

    fn extract_items(output: &str) -> Vec<TodoItem> {
        serde_json::from_str::<serde_json::Value>(output).unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| serde_json::from_value(item.clone()).unwrap())
            .collect()
    }

    #[test]
    fn name_and_schema() {
        let tool = TodoTool::new(test_security());
        assert_eq!(tool.name(), "todo");
        let schema = tool.parameters_schema();
        assert_eq!(schema["properties"]["action"]["type"], "string");
    }

    #[tokio::test]
    async fn create_returns_full_list() {
        let tool = TodoTool::new(test_security());
        let result = tool
            .execute(json!({
                "action": "create",
                "items": [
                    { "notes": "inspect current tools" },
                    { "notes": "draft schema", "status": "in_progress" }
                ]
            }))
            .await
            .unwrap();

        assert!(result.success, "{:?}", result.error);
        let items = extract_items(&result.output);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "todo_1");
        assert_eq!(items[0].status, TodoStatus::Open);
        assert_eq!(items[1].id, "todo_2");
        assert_eq!(items[1].status, TodoStatus::InProgress);
    }

    #[tokio::test]
    async fn update_returns_full_list() {
        let tool = TodoTool::new(test_security());
        tool.execute(json!({
            "action": "create",
            "items": [
                { "notes": "inspect current tools" },
                { "notes": "draft schema" }
            ]
        }))
        .await
        .unwrap();

        let result = tool
            .execute(json!({
                "action": "update",
                "items": [
                    { "id": "todo_1", "status": "done" },
                    { "id": "todo_2", "notes": "schema drafted", "status": "in_progress" }
                ]
            }))
            .await
            .unwrap();

        assert!(result.success, "{:?}", result.error);
        let items = extract_items(&result.output);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].status, TodoStatus::Done);
        assert_eq!(items[1].notes, "schema drafted");
        assert_eq!(items[1].status, TodoStatus::InProgress);
    }

    #[tokio::test]
    async fn list_returns_current_items() {
        let tool = TodoTool::new(test_security());
        tool.execute(json!({
            "action": "create",
            "items": [{ "notes": "inspect current tools" }]
        }))
        .await
        .unwrap();

        let result = tool.execute(json!({ "action": "list" })).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        let items = extract_items(&result.output);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "todo_1");
    }

    #[tokio::test]
    async fn clear_empties_current_items() {
        let tool = TodoTool::new(test_security());
        tool.execute(json!({
            "action": "create",
            "items": [
                { "notes": "inspect current tools" },
                { "notes": "draft schema" }
            ]
        }))
        .await
        .unwrap();

        let result = tool.execute(json!({ "action": "clear" })).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        let items = extract_items(&result.output);
        assert!(items.is_empty());
    }

    #[tokio::test]
    async fn clear_blocked_in_read_only_mode() {
        let tool = TodoTool::new(Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::ReadOnly,
            ..SecurityPolicy::default()
        }));
        let result = tool.execute(json!({ "action": "clear" })).await.unwrap();

        assert!(!result.success);
        assert!(result
            .error
            .as_deref()
            .unwrap_or("")
            .contains("read-only mode"));
    }

    #[tokio::test]
    async fn update_rejects_missing_item() {
        let tool = TodoTool::new(test_security());
        let result = tool
            .execute(json!({
                "action": "update",
                "items": [{ "id": "todo_999", "status": "done" }]
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap_or_default().contains("not found"));
    }

    #[tokio::test]
    async fn create_blocked_in_read_only_mode() {
        let tool = TodoTool::new(Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::ReadOnly,
            ..SecurityPolicy::default()
        }));
        let result = tool
            .execute(json!({
                "action": "create",
                "items": [{ "notes": "blocked task" }]
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result
            .error
            .as_deref()
            .unwrap_or("")
            .contains("read-only mode"));
    }

    #[tokio::test]
    async fn update_is_atomic_for_missing_ids() {
        let tool = TodoTool::new(test_security());
        tool.execute(json!({
            "action": "create",
            "items": [{ "notes": "inspect current tools" }]
        }))
        .await
        .unwrap();

        let result = tool
            .execute(json!({
                "action": "update",
                "items": [
                    { "id": "todo_1", "status": "done" },
                    { "id": "todo_999", "status": "done" }
                ]
            }))
            .await
            .unwrap();

        assert!(!result.success);

        let listed = tool.execute(json!({ "action": "list" })).await.unwrap();
        let items = extract_items(&listed.output);
        assert_eq!(items[0].status, TodoStatus::Open);
    }
}
