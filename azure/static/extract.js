// 解析老式提取命令输出的 JSON，纯前端处理，不发送到服务器。
(function (global) {
    "use strict";

    var ALIASES = {
        client_id: ["appId", "client_id", "clientId", "applicationId"],
        tenant_id: ["tenant", "tenant_id", "tenantId"],
        client_secret: ["password", "client_secret", "clientSecret", "secret"]
    };

    function pick(data, names) {
        for (var i = 0; i < names.length; i++) {
            var value = data[names[i]];
            if (typeof value === "string" && value.trim()) {
                return value.trim();
            }
        }
        return "";
    }

    function parseExtractedCredential(text) {
        var raw = String(text || "").trim();
        if (!raw) {
            return { ok: false, error: "请先粘贴提取命令输出的 JSON" };
        }
        // 容忍输出前后夹杂的其它文字，只取第一个 { 到最后一个 }
        var start = raw.indexOf("{");
        var end = raw.lastIndexOf("}");
        if (start < 0 || end <= start) {
            return { ok: false, error: "没找到 JSON，请把提取命令的输出整段粘贴进来" };
        }
        var data;
        try {
            data = JSON.parse(raw.slice(start, end + 1));
        } catch (e) {
            return { ok: false, error: "JSON 解析失败，请确认粘贴的是提取命令的完整输出" };
        }
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            return { ok: false, error: "JSON 格式不对，请把提取命令的输出整段粘贴进来" };
        }
        var result = {
            client_id: pick(data, ALIASES.client_id),
            tenant_id: pick(data, ALIASES.tenant_id),
            client_secret: pick(data, ALIASES.client_secret)
        };
        var missing = [];
        if (!result.client_id) missing.push("appId");
        if (!result.tenant_id) missing.push("tenant");
        if (!result.client_secret) missing.push("password");
        if (missing.length) {
            return { ok: false, error: "粘贴内容里缺少：" + missing.join("、") };
        }
        result.ok = true;
        return result;
    }

    global.parseExtractedCredential = parseExtractedCredential;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = { parseExtractedCredential: parseExtractedCredential };
    }
})(typeof window !== "undefined" ? window : globalThis);
