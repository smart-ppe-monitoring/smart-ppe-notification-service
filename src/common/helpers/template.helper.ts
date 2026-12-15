/**
 * Helper thay thế an toàn các biến placeholder dạng {{variableName}} trong chuỗi template.
 * @param template Chuỗi mẫu (ví dụ: "Chào {{fullName}}, mã xác thực là {{token}}")
 * @param variables Object chứa các giá trị biến (ví dụ: { fullName: "Nguyễn Văn A", token: "123456" })
 * @returns Chuỗi sau khi đã thay thế các biến
 */
export function renderTemplateString(
  template: string,
  variables: Record<string, unknown> = {},
  options: { escapeHtml?: boolean } = { escapeHtml: true },
): string {
  if (!template) return "";

  const shouldEscape = options.escapeHtml ?? true;

  return template.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_match, key) => {
    const value = variables[key];
    if (value === undefined || value === null) {
      return "";
    }
    const strVal = String(value);
    return shouldEscape ? escapeHtml(strVal) : strVal;
  });
}

/**
 * Escape các ký tự đặc biệt HTML để chống tấn công XSS / HTML Injection
 * trong nội dung email hoặc bất kỳ đầu ra HTML nào nhận dữ liệu từ người dùng.
 */
export function escapeHtml(str: string | undefined | null): string {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

/**
 * Loại bỏ các thẻ/thuộc tính HTML nguy hiểm (<script>, <iframe>, <object>, <embed>, on*=, javascript:)
 * cho mẫu thông báo HTML do quản trị viên soạn thảo.
 */
export function sanitizeBasicHtml(html: string | undefined | null): string {
  if (!html) return "";
  return String(html)
    .replace(/<\s*(script|iframe|object|embed|svg|math|form)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, "")
    .replace(/<\s*(script|iframe|object|embed|svg|math|form|meta|base|link)\b[^>]*\/?>/gi, "")
    .replace(/\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/\b(href|src|action|formaction|xlink:href)\s*=\s*(["'])\s*(?:javascript|vbscript|data:text\/html)\s*:[^"']*\2/gi, '$1=$2#$2');
}

/**
 * Che bớt địa chỉ email khi ghi log vận hành (giảm rò rỉ PII).
 */
export function maskEmail(email: string | undefined | null): string {
  if (!email || typeof email !== "string") return "";
  const atIdx = email.indexOf("@");
  if (atIdx <= 0) return "***";
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  const visible = local.length <= 2 ? local[0] || "*" : local.slice(0, 2);
  return `${visible}***@${domain}`;
}
