use super::traits::{Tool, ToolResult};
use crate::config::FeishuDocConfig;
use crate::security::policy::ToolOperation;
use crate::security::SecurityPolicy;
use anyhow::{Context, Result};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_TOKEN_TTL_SECS: u64 = 7200;
const TOKEN_REFRESH_SKEW_SECS: u64 = 120;
const FEISHU_SUCCESS_CODE: i64 = 0;
const BLOCK_TYPE_TEXT: i64 = 2;
const BLOCK_TYPE_HEADING1: i64 = 3;
const BLOCK_TYPE_BULLET: i64 = 12;
const BLOCK_TYPE_ORDERED: i64 = 13;
const BLOCK_TYPE_QUOTE: i64 = 15;
const BLOCK_TYPE_DIVIDER: i64 = 22;

pub struct FeishuDocTool {
    security: Arc<SecurityPolicy>,
    client: FeishuDocClient,
    max_read_chars: usize,
    allow_write: bool,
    allowed_docs: Vec<String>,
    allowed_folders: Vec<String>,
}

impl FeishuDocTool {
    pub fn new(security: Arc<SecurityPolicy>, config: FeishuDocConfig) -> Self {
        Self {
            security,
            client: FeishuDocClient::new(config.clone()),
            max_read_chars: config.max_read_chars,
            allow_write: config.allow_write,
            allowed_docs: config.allowed_docs,
            allowed_folders: config.allowed_folders,
        }
    }

    fn ensure_doc_allowed(&self, doc_token: &str) -> Result<()> {
        if self.allowed_docs.is_empty() {
            return Ok(());
        }

        if self.allowed_docs.iter().any(|allowed| allowed == doc_token) {
            Ok(())
        } else {
            anyhow::bail!("Document '{doc_token}' is not in feishu_doc.allowed_docs");
        }
    }

    fn truncate_content(&self, content: &str) -> String {
        if self.max_read_chars == 0 {
            return content.to_string();
        }

        if content.chars().count() <= self.max_read_chars {
            return content.to_string();
        }

        let mut truncated = content
            .chars()
            .take(self.max_read_chars)
            .collect::<String>();
        truncated.push_str("\n\n... [Truncated by feishu_doc.max_read_chars] ...");
        truncated
    }

    fn ensure_folder_allowed(&self, folder_token: Option<&str>) -> Result<()> {
        if self.allowed_folders.is_empty() {
            return Ok(());
        }

        let folder_token = folder_token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("folder_token is required by feishu_doc.allowed_folders")
            })?;

        if self
            .allowed_folders
            .iter()
            .any(|allowed| allowed == folder_token)
        {
            Ok(())
        } else {
            anyhow::bail!("Folder '{folder_token}' is not in feishu_doc.allowed_folders");
        }
    }
}

#[async_trait]
impl Tool for FeishuDocTool {
    fn name(&self) -> &str {
        "feishu_doc"
    }

    fn description(&self) -> &str {
        "Read and overwrite Feishu DocX documents using a dedicated Feishu application. \
        Supports three actions: read_doc, write_doc, and create_doc."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["read_doc", "write_doc", "create_doc"],
                    "description": "Action to perform."
                },
                "doc": {
                    "type": "string",
                    "description": "Feishu DocX document token or a full document URL."
                },
                "title": {
                    "type": "string",
                    "description": "Document title for create_doc."
                },
                "folder_token": {
                    "type": "string",
                    "description": "Optional folder token for create_doc."
                },
                "content": {
                    "type": "string",
                    "description": "Full replacement content for write_doc, or optional initial content for create_doc. Interpreted as simple Markdown."
                }
            },
            "required": ["action"]
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        let req: FeishuDocRequest = serde_json::from_value(args).context(
            "Invalid feishu_doc arguments: expected action/doc/title/folder_token/content fields",
        )?;

        match req.action.as_str() {
            "read_doc" => {
                let doc_value = req
                    .doc
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("Missing 'doc' parameter for read_doc"))?;
                let doc_token = extract_doc_token(doc_value)?;
                self.ensure_doc_allowed(&doc_token)?;
                self.security
                    .enforce_tool_operation(ToolOperation::Read, "feishu_doc.read_doc")
                    .map_err(anyhow::Error::msg)?;

                let metadata = self.client.get_document_metadata(&doc_token).await?;
                let content = self.client.get_raw_content(&doc_token).await?;
                let output = json!({
                    "doc_token": doc_token,
                    "title": metadata.title,
                    "url": metadata.url,
                    "content": self.truncate_content(&content),
                });

                Ok(ToolResult {
                    success: true,
                    output: serde_json::to_string_pretty(&output)?,
                    error: None,
                })
            }
            "write_doc" => {
                let doc_value = req
                    .doc
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("Missing 'doc' parameter for write_doc"))?;
                let doc_token = extract_doc_token(doc_value)?;
                self.ensure_doc_allowed(&doc_token)?;
                self.security
                    .enforce_tool_operation(ToolOperation::Act, "feishu_doc.write_doc")
                    .map_err(anyhow::Error::msg)?;

                if !self.allow_write {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some("write_doc is disabled by feishu_doc.allow_write=false".into()),
                    });
                }

                let content = req
                    .content
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("Missing 'content' parameter for write_doc"))?;
                let metadata = self.client.get_document_metadata(&doc_token).await?;
                self.client.overwrite_document(&doc_token, content).await?;

                let output = json!({
                    "doc_token": doc_token,
                    "title": metadata.title,
                    "url": metadata.url,
                    "written_chars": content.chars().count(),
                });

                Ok(ToolResult {
                    success: true,
                    output: serde_json::to_string_pretty(&output)?,
                    error: None,
                })
            }
            "create_doc" => {
                self.security
                    .enforce_tool_operation(ToolOperation::Act, "feishu_doc.create_doc")
                    .map_err(anyhow::Error::msg)?;

                if !self.allow_write {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(
                            "create_doc is disabled by feishu_doc.allow_write=false".into(),
                        ),
                    });
                }

                let title = req
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("Missing 'title' parameter for create_doc"))?;
                let folder_token = req.folder_token.as_deref();
                self.ensure_folder_allowed(folder_token)?;

                let metadata = self.client.create_document(title, folder_token).await?;
                self.ensure_doc_allowed(&metadata.doc_token)?;

                let written_chars = if let Some(content) = req.content.as_deref() {
                    if content.trim().is_empty() {
                        0
                    } else {
                        self.client
                            .overwrite_document(&metadata.doc_token, content)
                            .await?;
                        content.chars().count()
                    }
                } else {
                    0
                };

                let output = json!({
                    "doc_token": metadata.doc_token,
                    "title": metadata.title,
                    "url": metadata.url,
                    "written_chars": written_chars,
                });

                Ok(ToolResult {
                    success: true,
                    output: serde_json::to_string_pretty(&output)?,
                    error: None,
                })
            }
            other => Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some(format!(
                    "Unsupported action '{other}'. Supported actions: read_doc, write_doc, create_doc"
                )),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct FeishuDocRequest {
    action: String,
    #[serde(default)]
    doc: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    folder_token: Option<String>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Clone)]
struct FeishuDocClient {
    http: reqwest::Client,
    base_url: String,
    app_id: String,
    app_secret: String,
    token_cache: Arc<Mutex<Option<CachedTenantToken>>>,
}

impl FeishuDocClient {
    fn new(config: FeishuDocConfig) -> Self {
        let timeout_secs = if config.timeout_secs == 0 {
            30
        } else {
            config.timeout_secs
        };
        let builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(10))
            .user_agent("ZeroClaw/0.1 (feishu_doc)");
        let builder = crate::config::apply_runtime_proxy_to_builder(builder, "tool.feishu_doc");
        let http = builder
            .build()
            .expect("failed to build feishu_doc HTTP client");

        Self {
            http,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            app_id: config.app_id.unwrap_or_default(),
            app_secret: config.app_secret.unwrap_or_default(),
            token_cache: Arc::new(Mutex::new(None)),
        }
    }

    async fn get_document_metadata(&self, doc_token: &str) -> Result<DocumentMetadata> {
        let data = self
            .request_json(
                reqwest::Method::GET,
                &format!("/docx/v1/documents/{doc_token}"),
                None,
            )
            .await?;
        let title = data
            .get("document")
            .and_then(|v| v.get("title"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let url = data
            .get("document")
            .and_then(|v| v.get("url"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("https://feishu.cn/docx/{doc_token}"));

        Ok(DocumentMetadata {
            doc_token: doc_token.to_string(),
            title,
            url,
        })
    }

    async fn get_raw_content(&self, doc_token: &str) -> Result<String> {
        let data = self
            .request_json(
                reqwest::Method::GET,
                &format!("/docx/v1/documents/{doc_token}/raw_content"),
                None,
            )
            .await?;
        Ok(data
            .get("content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    async fn overwrite_document(&self, doc_token: &str, content: &str) -> Result<()> {
        self.ensure_credentials()?;

        let root = self.get_root_block(doc_token).await?;
        if root.children_count > 0 {
            let body = json!({
                "start_index": 0,
                "end_index": root.children_count,
            });
            let path = format!(
                "/docx/v1/documents/{doc_token}/blocks/{}/children/batch_delete",
                root.block_id
            );
            self.request_json(reqwest::Method::DELETE, &path, Some(body))
                .await?;
        }

        let blocks = markdown_to_feishu_blocks(content);
        if blocks.is_empty() {
            return Ok(());
        }

        for chunk in blocks.chunks(50) {
            let body = json!({
                "index": -1,
                "children": chunk,
            });
            let path = format!(
                "/docx/v1/documents/{doc_token}/blocks/{}/children",
                root.block_id
            );
            self.request_json(reqwest::Method::POST, &path, Some(body))
                .await?;
        }

        Ok(())
    }

    async fn create_document(
        &self,
        title: &str,
        folder_token: Option<&str>,
    ) -> Result<DocumentMetadata> {
        self.ensure_credentials()?;

        let trimmed_folder = folder_token
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let (path, body) = if let Some(folder_token) = trimmed_folder {
            (
                format!("/drive/explorer/v2/folder/{folder_token}/file"),
                json!({
                    "title": title,
                    "type": "docx",
                }),
            )
        } else {
            (
                "/docx/v1/documents".to_string(),
                json!({
                    "title": title,
                }),
            )
        };

        let data = self
            .request_json(reqwest::Method::POST, &path, Some(body))
            .await?;

        if trimmed_folder.is_some() {
            let doc_token = data
                .get("token")
                .or_else(|| data.get("obj_token"))
                .or_else(|| data.get("document_token"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    anyhow::anyhow!("Feishu create_doc response missing folder-created doc token")
                })?;
            return self.get_document_metadata(doc_token).await;
        }

        let document = data.get("document").ok_or_else(|| {
            anyhow::anyhow!("Feishu create_doc response missing document payload")
        })?;
        let doc_token = document
            .get("document_id")
            .or_else(|| document.get("document_token"))
            .or_else(|| document.get("token"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("Feishu create_doc response missing document token"))?;
        let resolved_title = document
            .get("title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(title)
            .to_string();
        let url = document
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("https://feishu.cn/docx/{doc_token}"));

        Ok(DocumentMetadata {
            doc_token: doc_token.to_string(),
            title: resolved_title,
            url,
        })
    }

    async fn get_root_block(&self, doc_token: &str) -> Result<RootBlockInfo> {
        let data = self
            .request_json(
                reqwest::Method::GET,
                &format!("/docx/v1/documents/{doc_token}/blocks"),
                None,
            )
            .await?;
        let items = data
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("Feishu response missing block items"))?;

        for item in items {
            let block_id = item
                .get("block_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let block_type = item
                .get("block_type")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or_default();
            if block_id == doc_token || block_type == 1 {
                let children_count = item
                    .get("children")
                    .and_then(serde_json::Value::as_array)
                    .map(std::vec::Vec::len)
                    .unwrap_or(0);
                return Ok(RootBlockInfo {
                    block_id: block_id.to_string(),
                    children_count,
                });
            }
        }

        Ok(RootBlockInfo {
            block_id: doc_token.to_string(),
            children_count: 0,
        })
    }

    fn ensure_credentials(&self) -> Result<()> {
        if self.app_id.trim().is_empty() {
            anyhow::bail!("feishu_doc.app_id is required when feishu_doc is enabled");
        }
        if self.app_secret.trim().is_empty() {
            anyhow::bail!("feishu_doc.app_secret is required when feishu_doc is enabled");
        }
        Ok(())
    }

    async fn tenant_access_token(&self) -> Result<String> {
        self.ensure_credentials()?;

        if let Some(cached) = self.token_cache.lock().clone() {
            if Instant::now() < cached.refresh_after {
                return Ok(cached.value);
            }
        }

        let url = format!("{}/auth/v3/tenant_access_token/internal", self.base_url);
        let response = self
            .http
            .post(url)
            .json(&json!({
                "app_id": self.app_id,
                "app_secret": self.app_secret,
            }))
            .send()
            .await
            .context("Failed to request Feishu tenant access token")?;
        let status = response.status();
        let body: serde_json::Value = response
            .json()
            .await
            .context("Failed to decode Feishu tenant access token response")?;

        if !status.is_success() {
            anyhow::bail!("Feishu token request failed: status={status}, body={body}");
        }

        ensure_feishu_success(&body)?;
        let token = body
            .get("tenant_access_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("Missing tenant_access_token in Feishu response"))?
            .to_string();
        let ttl = body
            .get("expire")
            .or_else(|| body.get("expires_in"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_TOKEN_TTL_SECS)
            .max(1);
        let refresh_after = Instant::now()
            + Duration::from_secs(ttl.saturating_sub(TOKEN_REFRESH_SKEW_SECS).max(1));
        *self.token_cache.lock() = Some(CachedTenantToken {
            value: token.clone(),
            refresh_after,
        });
        Ok(token)
    }

    async fn request_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let token = self.tenant_access_token().await?;
        let url = format!("{}{}", self.base_url, path);
        let mut request = self.http.request(method, url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }

        let response = request.send().await?;
        let status = response.status();
        let payload: serde_json::Value = response
            .json()
            .await
            .context("Failed to decode Feishu response body")?;
        if !status.is_success() {
            anyhow::bail!("Feishu request failed: status={status}, body={payload}");
        }
        ensure_feishu_success(&payload)?;
        Ok(payload
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Object(Default::default())))
    }
}

#[derive(Clone)]
struct CachedTenantToken {
    value: String,
    refresh_after: Instant,
}

struct DocumentMetadata {
    doc_token: String,
    title: String,
    url: String,
}

struct RootBlockInfo {
    block_id: String,
    children_count: usize,
}

fn ensure_feishu_success(body: &serde_json::Value) -> Result<()> {
    let code = body
        .get("code")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or_default();
    if code == FEISHU_SUCCESS_CODE {
        return Ok(());
    }

    let msg = body
        .get("msg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown Feishu API error");
    anyhow::bail!("Feishu API error {code}: {msg}")
}

fn extract_doc_token(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Document token/URL cannot be empty");
    }

    if !trimmed.contains("://") {
        return Ok(trimmed.to_string());
    }

    let marker = "/docx/";
    let start = trimmed
        .find(marker)
        .ok_or_else(|| anyhow::anyhow!("Unsupported Feishu Doc URL: expected '/docx/{{token}}'"))?
        + marker.len();
    let remainder = &trimmed[start..];
    let token = remainder
        .split(['?', '#', '/'])
        .next()
        .unwrap_or_default()
        .trim();
    if token.is_empty() {
        anyhow::bail!("Could not extract document token from URL");
    }
    Ok(token.to_string())
}

fn markdown_to_feishu_blocks(content: &str) -> Vec<serde_json::Value> {
    let mut blocks = Vec::new();
    let mut in_code_block = false;
    let mut code_lines: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim_end();
        if line.starts_with("```") {
            if in_code_block {
                if !code_lines.is_empty() {
                    blocks.push(make_text_block(code_lines.join("\n")));
                    code_lines.clear();
                }
                in_code_block = false;
            } else {
                in_code_block = true;
            }
            continue;
        }

        if in_code_block {
            code_lines.push(line.to_string());
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("# ") {
            blocks.push(make_heading_block(rest.to_string()));
        } else if let Some(rest) = trimmed.strip_prefix("- ") {
            blocks.push(make_list_block(BLOCK_TYPE_BULLET, rest.to_string()));
        } else if let Some(rest) = trimmed.strip_prefix("* ") {
            blocks.push(make_list_block(BLOCK_TYPE_BULLET, rest.to_string()));
        } else if is_ordered_list_item(trimmed) {
            let text = trimmed
                .split_once(". ")
                .map(|(_, rest)| rest)
                .unwrap_or(trimmed)
                .to_string();
            blocks.push(make_list_block(BLOCK_TYPE_ORDERED, text));
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            blocks.push(make_quote_block(rest.to_string()));
        } else if trimmed == "---" || trimmed == "***" {
            blocks.push(make_divider_block());
        } else {
            blocks.push(make_text_block(trimmed.to_string()));
        }
    }

    if !code_lines.is_empty() {
        blocks.push(make_text_block(code_lines.join("\n")));
    }

    blocks
}

fn is_ordered_list_item(line: &str) -> bool {
    let Some((prefix, _)) = line.split_once(". ") else {
        return false;
    };
    !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_digit())
}

fn make_text_block(content: String) -> serde_json::Value {
    json!({
        "block_type": BLOCK_TYPE_TEXT,
        "text": {
            "elements": [text_element(content)],
            "style": {}
        }
    })
}

fn make_heading_block(content: String) -> serde_json::Value {
    json!({
        "block_type": BLOCK_TYPE_HEADING1,
        "heading1": {
            "elements": [text_element(content)],
            "style": {}
        }
    })
}

fn make_list_block(block_type: i64, content: String) -> serde_json::Value {
    let key = if block_type == BLOCK_TYPE_BULLET {
        "bullet"
    } else {
        "ordered"
    };
    let mut block = serde_json::Map::new();
    block.insert("block_type".into(), json!(block_type));
    block.insert(
        key.into(),
        json!({
            "elements": [text_element(content)],
            "style": {}
        }),
    );
    serde_json::Value::Object(block)
}

fn make_quote_block(content: String) -> serde_json::Value {
    json!({
        "block_type": BLOCK_TYPE_QUOTE,
        "quote": {
            "elements": [text_element(content)],
            "style": {}
        }
    })
}

fn make_divider_block() -> serde_json::Value {
    json!({
        "block_type": BLOCK_TYPE_DIVIDER,
        "divider": {}
    })
}

fn text_element(content: String) -> serde_json::Value {
    json!({
        "text_run": {
            "content": content
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::SecurityPolicy;

    #[test]
    fn extract_doc_token_accepts_token_and_url() {
        assert_eq!(extract_doc_token("doxcn123").unwrap(), "doxcn123");
        assert_eq!(
            extract_doc_token("https://example.feishu.cn/docx/doxcn456?from=app").unwrap(),
            "doxcn456"
        );
    }

    #[test]
    fn extract_doc_token_rejects_invalid_url() {
        let err = extract_doc_token("https://example.feishu.cn/wiki/abc").unwrap_err();
        assert!(err.to_string().contains("/docx/"));
    }

    #[test]
    fn markdown_to_feishu_blocks_maps_basic_syntax() {
        let blocks = markdown_to_feishu_blocks(
            "# Title\nParagraph\n- Bullet\n1. Ordered\n> Quote\n---\n```rs\nlet x = 1;\n```",
        );
        assert_eq!(blocks.len(), 7);
        assert_eq!(blocks[0]["block_type"], BLOCK_TYPE_HEADING1);
        assert_eq!(blocks[1]["block_type"], BLOCK_TYPE_TEXT);
        assert_eq!(blocks[2]["block_type"], BLOCK_TYPE_BULLET);
        assert_eq!(blocks[3]["block_type"], BLOCK_TYPE_ORDERED);
        assert_eq!(blocks[4]["block_type"], BLOCK_TYPE_QUOTE);
        assert_eq!(blocks[5]["block_type"], BLOCK_TYPE_DIVIDER);
        assert_eq!(blocks[6]["block_type"], BLOCK_TYPE_TEXT);
    }

    #[test]
    fn markdown_to_feishu_blocks_ignores_blank_lines() {
        let blocks = markdown_to_feishu_blocks("Line 1\n\nLine 2\n");
        assert_eq!(blocks.len(), 2);
    }

    #[test]
    fn parameters_schema_includes_create_doc() {
        let tool = FeishuDocTool::new(
            Arc::new(SecurityPolicy::default()),
            FeishuDocConfig::default(),
        );
        let schema = tool.parameters_schema();
        let actions = schema["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect::<Vec<_>>();
        assert!(actions.contains(&"create_doc"));
    }

    #[test]
    fn folder_allowlist_requires_matching_folder() {
        let tool = FeishuDocTool::new(
            Arc::new(SecurityPolicy::default()),
            FeishuDocConfig {
                allowed_folders: vec!["fldcn123".into()],
                ..FeishuDocConfig::default()
            },
        );

        assert!(tool.ensure_folder_allowed(Some("fldcn123")).is_ok());
        assert!(tool.ensure_folder_allowed(None).is_err());
        assert!(tool.ensure_folder_allowed(Some("fldcn999")).is_err());
    }
}
