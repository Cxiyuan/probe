/**
 * 由 scripts/sync-openapi.mjs 生成，请勿手改。
 * 来源：BFF GET /api/ui/v1/openapi.json
 * 更新：npm run sync:openapi（CI openapi-contract job 会做漂移检查）
 */
export interface paths {
    "/api/ui/v1/healthz": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Healthz */
        get: operations["healthz_api_ui_v1_healthz_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/auth/login": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Login */
        post: operations["login_api_ui_v1_auth_login_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/auth/bootstrap": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Bootstrap */
        post: operations["bootstrap_api_ui_v1_auth_bootstrap_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/auth/logout": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Logout */
        post: operations["logout_api_ui_v1_auth_logout_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/auth/session": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Session Info */
        get: operations["session_info_api_ui_v1_auth_session_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/overview": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Overview */
        get: operations["overview_api_ui_v1_overview_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/stats": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Stats */
        get: operations["stats_api_ui_v1_stats_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/engines": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Engines */
        get: operations["engines_api_ui_v1_engines_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/engines/zeek/check": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Engine Check
         * @description 透传 probe 的同步 check_once()；POST 需要 CSRF（路由级已挂载）。
         */
        post: operations["engine_check_api_ui_v1_engines_zeek_check_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/stats/history": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Stats History */
        get: operations["stats_history_api_ui_v1_stats_history_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Effective Config
         * @description probe 启动时合并后的有效配置（凭据已脱敏）。只读，不含写入能力。
         */
        get: operations["effective_config_api_ui_v1_config_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config/draft": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Read Draft */
        get: operations["read_draft_api_ui_v1_config_draft_get"];
        /** Save Draft */
        put: operations["save_draft_api_ui_v1_config_draft_put"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config/validate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Validate Config */
        post: operations["validate_config_api_ui_v1_config_validate_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config/apply": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Apply Config */
        post: operations["apply_config_api_ui_v1_config_apply_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config/revisions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List Revisions */
        get: operations["list_revisions_api_ui_v1_config_revisions_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/config/revisions/{revision}/rollback": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Rollback Config */
        post: operations["rollback_config_api_ui_v1_config_revisions__revision__rollback_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/system/restart": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Restart Probe */
        post: operations["restart_probe_api_ui_v1_system_restart_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/rules": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List Rules */
        get: operations["list_rules_api_ui_v1_rules_get"];
        put?: never;
        /** Create Rule */
        post: operations["create_rule_api_ui_v1_rules_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/rules/export": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Export Rules */
        get: operations["export_rules_api_ui_v1_rules_export_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/rules/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Import Rules */
        post: operations["import_rules_api_ui_v1_rules_import_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/rules/delete": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Delete Rules */
        post: operations["delete_rules_api_ui_v1_rules_delete_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/rules/{rule_id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get Rule */
        get: operations["get_rule_api_ui_v1_rules__rule_id__get"];
        /** Update Rule */
        put: operations["update_rule_api_ui_v1_rules__rule_id__put"];
        post?: never;
        /** Delete Rule */
        delete: operations["delete_rule_api_ui_v1_rules__rule_id__delete"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/logs": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Logs */
        get: operations["logs_api_ui_v1_logs_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/logs/stream": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Logs Stream
         * @description journald 实时尾随。
         *
         *     ``lines`` 是**过滤前**的回放条数上限（与 ``GET /logs`` 的 ``limit`` 同口径）：
         *     带 ``q`` 时先回放的若干行可能全被过滤掉，流里只出现命中项。
         */
        get: operations["logs_stream_api_ui_v1_logs_stream_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/settings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Read Settings */
        get: operations["read_settings_api_ui_v1_settings_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/settings/password": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Change Password */
        post: operations["change_password_api_ui_v1_settings_password_post"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/audit": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read Audit
         * @description 按 ``ts_ms DESC, id DESC`` 倒序列出审计事件（session 必需，GET 免 CSRF）。
         *
         *     翻页用 ``(ts_ms, id)`` 逆向游标：把上页的 ``next_cursor`` 原样回传给
         *     ``before_ts_ms`` + ``before_id``（两者必须同时给），就能绕过 ``limit`` 上限看到
         *     更早的事件；``has_more=false`` 时 ``next_cursor`` 为 ``null``。
         *
         *     同步处理器：store 是短连接 SQLite 读，交给 FastAPI 的线程池，不阻塞事件循环
         *     （同 ``journald`` 读取走 ``asyncio.to_thread`` 的理由）。
         */
        get: operations["read_audit_api_ui_v1_audit_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/system": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** System Info */
        get: operations["system_info_api_ui_v1_system_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/ui/v1/version": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Version Info
         * @description BFF/probe/helper 三方版本清单（会话必需，GET 免 CSRF）。
         *
         *     probe（``/api/v1/health``）与 helper（``version`` 动作）并行取；**任何一方失败都
         *     仍是 200**：probe 不可达 → ``probe.reachable=false``，helper 不可用 →
         *     ``helper.available=false``，各自带 ``error.code/message``。版本页不能因为对端掉线
         *     而整页 5xx。connector 的版本 probe/helper 都还没暴露，固定 null + reason。
         */
        get: operations["version_info_api_ui_v1_version_get"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        /** ApplyBody */
        ApplyBody: {
            /** Revision */
            revision: string;
            /** Expected Revision */
            expected_revision?: string | null;
            /** Restart */
            restart: boolean;
        };
        /**
         * ApplyResponse
         * @description ``POST /config/apply``：helper 结果 + 本次用掉的草稿 revision。
         */
        ApplyResponse: {
            /** Path */
            path: string;
            /** Revision */
            revision: string;
            /** Previous Revision */
            previous_revision: string;
            /** Backup */
            backup?: string | null;
            /** Restarted */
            restarted: boolean;
            /** Draft Revision */
            draft_revision: string;
        };
        /**
         * AuditCursor
         * @description 翻页游标：与列表排序键 ``(ts_ms, id)`` 一一对应，作为下一页的上界（不含）。
         */
        AuditCursor: {
            /** Ts Ms */
            ts_ms: number;
            /** Id */
            id: number;
        };
        /**
         * AuditEvent
         * @description 一条审计事件。字段是白名单，没有 detail，也就没有夹带请求体的可能。
         */
        AuditEvent: {
            /** Id */
            id: number;
            /** Ts Ms */
            ts_ms: number;
            /** Actor */
            actor: string;
            /** Method */
            method: string;
            /** Path */
            path: string;
            /** Status */
            status: number;
            /** Result */
            result: string;
            /** Action */
            action: string;
            /** Client Ip */
            client_ip: string;
        };
        /**
         * AuditListResponse
         * @description 一页审计事件；``events`` 形状不变，``has_more``/``next_cursor`` 是追加字段。
         */
        AuditListResponse: {
            /** Count */
            count: number;
            /** Events */
            events: components["schemas"]["AuditEvent"][];
            /**
             * Has More
             * @default false
             */
            has_more: boolean;
            next_cursor?: components["schemas"]["AuditCursor"] | null;
        };
        /**
         * BffInfo
         * @description BFF 自身的版本/阶段/契约与进程运行时长。
         */
        BffInfo: {
            /** Version */
            version: string;
            /** Phase */
            phase: string;
            /** Contract */
            contract: string;
            /** Uptime S */
            uptime_s: number;
        };
        /** BootstrapBody */
        BootstrapBody: {
            /** Token */
            token: string;
            /** Password */
            password: string;
        };
        /**
         * Capability
         * @description 能力矩阵的一项：UI 据此渲染「已开放 / 待开放 + 依赖什么」。
         */
        Capability: {
            /** Id */
            id: string;
            /** Available */
            available: boolean;
            /** Path */
            path?: string | null;
            /** Requires */
            requires?: string | null;
        };
        /**
         * ChangePasswordResponse
         * @description ``POST /settings/password``：新会话（同 ``SessionResponse``）+ 吊销数。
         *
         *     改口令是凭据轮换：``sessions_revoked`` 是被作废的旧会话数，新会话已通过
         *     ``Set-Cookie`` 下发。继承 ``SessionResponse`` 是为了让 UI 继续用同一套会话投影，
         *     只多一个字段（QA P2：这个端点以前没挂 ``response_model``，OpenAPI 里是自由 dict）。
         */
        ChangePasswordResponse: {
            /** Authenticated */
            authenticated: boolean;
            /** Username */
            username?: string | null;
            /** Csrf Token */
            csrf_token?: string | null;
            /** Expires At */
            expires_at?: number | null;
            /** Phase */
            phase?: string | null;
            /** Sessions Revoked */
            sessions_revoked: number;
        };
        /** DeleteBody */
        DeleteBody: {
            /** Ids */
            ids: unknown[];
        };
        /**
         * DeleteResult
         * @description ``DELETE /rules/{id}`` 与 ``POST /rules/delete``：删掉的条数。
         */
        DeleteResult: {
            /** Deleted */
            deleted: number;
        };
        /** DraftBody */
        DraftBody: {
            /** Content */
            content: string;
        };
        /**
         * DraftResponse
         * @description ``GET|PUT /config/draft``：规范化后的草稿全文与它自己的 revision。
         */
        DraftResponse: {
            /** Revision */
            revision: string;
            /** Sha256 */
            sha256: string;
            /** Size */
            size: number;
            /** Created At */
            created_at: number;
            /** Content */
            content: string;
        };
        /**
         * ExportDocument
         * @description ``GET /rules/export``：导出的 JSON 文件（``schema`` 是文件格式标识）。
         *
         *     字段名带下划线 + ``alias``：``schema`` 与 ``BaseModel.schema`` 撞名，直接当字段名
         *     会触发 pydantic 的 shadows-attribute 警告；``alias`` 保证 JSON 与 OpenAPI 里的键
         *     仍是 ``schema``（FastAPI 序列化与生成 schema 都走 ``by_alias``）。
         */
        ExportDocument: {
            /** Schema */
            schema: string;
            /** Exported At */
            exported_at: string;
            /** Count */
            count: number;
            /** Rules */
            rules: components["schemas"]["Rule"][];
        };
        /** HTTPValidationError */
        HTTPValidationError: {
            /** Detail */
            detail?: components["schemas"]["ValidationError"][];
        };
        /**
         * HealthzResponse
         * @description ``GET /healthz``（公开）：只回存活与版本，不泄漏任何状态。
         */
        HealthzResponse: {
            /** Status */
            status: string;
            /** Service */
            service: string;
            /** Version */
            version: string;
            /** Phase */
            phase: string;
            /** Contract */
            contract: string;
        };
        /**
         * HistoryResponse
         * @description ``GET /stats/history``：窗口参数回显 + 采样序列 + 降采样标识。
         *
         *     ``count`` 是**本次返回**的样本条数；``sampled=true`` 时 ``stride = ceil(n / 5000)``，
         *     序列是窗口内 ``n`` 条样本的等距子集（含首尾）。客户端必须把 ``sampled`` 画成
         *     「抽样」标记，不能把 ``count`` 当成窗口里的真实条数（QA P1）。
         */
        HistoryResponse: {
            /** Window S */
            window_s: number;
            /** Requested */
            requested: string;
            /** Retention S */
            retention_s: number;
            /** Interval S */
            interval_s: number;
            /** Source */
            source: string;
            /** Count */
            count: number;
            /**
             * Sampled
             * @default false
             */
            sampled: boolean;
            /**
             * Stride
             * @default 1
             */
            stride: number;
            /** Samples */
            samples: components["schemas"]["StatsSample"][];
        };
        /** ImportBody */
        ImportBody: {
            /** Rules */
            rules: unknown[];
            /**
             * Dry Run
             * @default false
             */
            dry_run: boolean;
        };
        /**
         * ImportItemError
         * @description 导入时 probe 拒绝单条规则的原因（与错误封套的 ``error`` 同构）。
         */
        ImportItemError: {
            /** Code */
            code: string;
            /** Message */
            message: string;
        };
        /**
         * ImportItemResult
         * @description 逐条导入结果：成功带 ``rule``，失败带 ``error``，不成功的一侧是 null。
         *
         *     ``shape_ok`` 只在 ``dry_run``（``validation=shape_only``）里出现：它只表示 BFF 的
         *     形状校验过了，**不代表** probe 的语义校验会放行。
         */
        ImportItemResult: {
            /** Index */
            index: number;
            /** Ok */
            ok: boolean;
            /** Shape Ok */
            shape_ok?: boolean | null;
            rule?: components["schemas"]["Rule"] | null;
            error?: components["schemas"]["ImportItemError"] | null;
        };
        /**
         * ImportResult
         * @description ``POST /rules/import``：试运行只回 ``count``，真导入回 ``created``/``failed``。
         *
         *     两种形态共用这个模型；路由用 ``response_model_exclude_none=True`` 输出，所以没值的
         *     顶层/逐条字段不会以 null 出现，响应体与建模前逐字段一致。
         *     ``validation`` 在试运行时是 ``"shape_only"``（BFF 只验形状、没跑 probe 语义校验），
         *     真导入时为 null（不输出）。
         */
        ImportResult: {
            /** Dry Run */
            dry_run: boolean;
            /** Count */
            count?: number | null;
            /** Created */
            created?: number | null;
            /** Failed */
            failed?: number | null;
            /** Validation */
            validation?: string | null;
            /** Results */
            results: components["schemas"]["ImportItemResult"][];
        };
        /**
         * LogEntry
         * @description 一条 journald 记录（与 SSE 帧的 ``data`` 同构）。
         */
        LogEntry: {
            /** Ts */
            ts: string;
            /** Level */
            level: string;
            /** Unit */
            unit: string;
            /** Message */
            message: string;
        };
        /** LoginBody */
        LoginBody: {
            /** Password */
            password: string;
        };
        /**
         * LogsResponse
         * @description ``GET /logs``：一次性读取的日志列表；``q`` 是规范化后的关键字（没给就是 null）。
         */
        LogsResponse: {
            /** Unit */
            unit: string;
            /** Source */
            source: string;
            /** Q */
            q?: string | null;
            /** Count */
            count: number;
            /** Entries */
            entries: components["schemas"]["LogEntry"][];
        };
        /**
         * OverviewResponse
         * @description ``GET /overview``：一次请求喂满概览页。
         */
        OverviewResponse: {
            /** Generated At Ms */
            generated_at_ms: number;
            /** Cached */
            cached: boolean;
            bff: components["schemas"]["BffInfo"];
            probe: components["schemas"]["ProbeOverview"];
            system: components["schemas"]["SystemOverview"];
            sampler: components["schemas"]["SamplerOverview"];
        };
        /** PasswordChangeBody */
        PasswordChangeBody: {
            /** Current Password */
            current_password: string;
            /** New Password */
            new_password: string;
        };
        /**
         * ProbeOverview
         * @description 探针聚合态；``available=false`` 时三个 data 字段为 null，``error`` 带 code/message。
         */
        ProbeOverview: {
            /** Available */
            available: boolean;
            /** Base Url */
            base_url: string;
            /** Unit */
            unit: string;
            /** Health */
            health?: {
                [key: string]: unknown;
            } | null;
            /** Engines */
            engines?: {
                [key: string]: unknown;
            } | null;
            /** Stats */
            stats?: {
                [key: string]: unknown;
            } | null;
            /** Error */
            error?: {
                [key: string]: unknown;
            } | null;
        };
        /**
         * RestartResponse
         * @description ``POST /system/restart``：helper 的 ``systemctl restart`` 结果（stderr 尾部）。
         */
        RestartResponse: {
            /** Unit */
            unit: string;
            /** Exit Code */
            exit_code: number;
            /** Stderr Tail */
            stderr_tail: string;
        };
        /**
         * RevisionEntry
         * @description ``.revisions/`` 下的一份备份（不含内容）。
         */
        RevisionEntry: {
            /** Revision */
            revision: string;
            /** Size */
            size: number;
            /** Created At */
            created_at: string;
        };
        /**
         * RevisionsResponse
         * @description ``GET /config/revisions``：备份列表（新→旧）+ 当前生效 revision。
         */
        RevisionsResponse: {
            /** Revisions */
            revisions: components["schemas"]["RevisionEntry"][];
            /** Active */
            active: string;
        };
        /** RollbackBody */
        RollbackBody: {
            /** Restart */
            restart: boolean;
        };
        /**
         * RollbackResponse
         * @description ``POST /config/revisions/{rev}/rollback``：回滚本身就是一次 apply。
         */
        RollbackResponse: {
            /** Path */
            path: string;
            /** Revision */
            revision: string;
            /** Previous Revision */
            previous_revision: string;
            /** Backup */
            backup?: string | null;
            /** Restarted */
            restarted: boolean;
            /** Rolled Back From */
            rolled_back_from: string;
        };
        /**
         * Rule
         * @description 单条规则（probe 的 filters 记录）；``dst_port`` 可以是数字或 ``"any"``。
         */
        Rule: {
            /** Id */
            id: number;
            /** Src Ip */
            src_ip: string;
            /** Dst Ip */
            dst_ip: string;
            /** Dst Port */
            dst_port: number | string;
            /** Proto */
            proto: string;
            /** Created At */
            created_at?: string | null;
            /** Updated At */
            updated_at?: string | null;
        };
        /**
         * RuleResponse
         * @description ``GET|PUT /rules/{id}`` 与 ``POST /rules``（201）：单条规则封套。
         */
        RuleResponse: {
            rule: components["schemas"]["Rule"];
        };
        /**
         * RulesResponse
         * @description ``GET /rules``：过滤后的规则列表 + 条数。
         */
        RulesResponse: {
            /** Rules */
            rules: components["schemas"]["Rule"][];
            /** Count */
            count: number;
        };
        /**
         * SamplerOverview
         * @description 采样器参数与计数器。
         */
        SamplerOverview: {
            /** Interval S */
            interval_s: number;
            /** Retention S */
            retention_s: number;
            /** Samples */
            samples: number;
            /** Errors */
            errors: number;
            /** Last Ts Ms */
            last_ts_ms?: number | null;
            /** Persist Retention S */
            persist_retention_s: number;
            /** Persist Errors */
            persist_errors: number;
        };
        /**
         * SessionResponse
         * @description ``/auth/login``、``/auth/bootstrap``、``/auth/session``、``/auth/logout``。
         *
         *     ``expires_at`` 是 Unix 秒；``phase`` 只在真会话里有值，logout 与匿名态返回 null
         *     （字段存在并可为 null，而不是从 schema 里消失）。
         */
        SessionResponse: {
            /** Authenticated */
            authenticated: boolean;
            /** Username */
            username?: string | null;
            /** Csrf Token */
            csrf_token?: string | null;
            /** Expires At */
            expires_at?: number | null;
            /** Phase */
            phase?: string | null;
        };
        /**
         * SettingsBff
         * @description ``GET /settings`` 的 ``bff`` 段：监听地址与库路径。
         */
        SettingsBff: {
            /** Version */
            version: string;
            /** Phase */
            phase: string;
            /** Contract */
            contract: string;
            /** Uptime S */
            uptime_s: number;
            /** Host */
            host: string;
            /** Port */
            port: number;
            /** Db Path */
            db_path: string;
        };
        /**
         * SettingsLogs
         * @description ``GET /settings`` 的 ``logs`` 段：日志来源/上限与 SSE 名额观测值。
         */
        SettingsLogs: {
            /** Source */
            source: string;
            /** Unit */
            unit: string;
            /** Limit Max */
            limit_max: number;
            /** Query Max Len */
            query_max_len: number;
            /** Stream Max */
            stream_max: number;
            /** Active Streams */
            active_streams: number;
        };
        /**
         * SettingsProbe
         * @description ``GET /settings`` 的 ``probe`` 段：探针地址/unit/鉴权方式。
         */
        SettingsProbe: {
            /** Base Url */
            base_url: string;
            /** Unit */
            unit: string;
            /** Api Scope */
            api_scope: string;
            /** Probe Auth */
            probe_auth: string;
        };
        /**
         * SettingsResponse
         * @description ``GET /settings``：只读运行参数 + 能力矩阵。
         */
        SettingsResponse: {
            /** Generated At Ms */
            generated_at_ms: number;
            bff: components["schemas"]["SettingsBff"];
            probe: components["schemas"]["SettingsProbe"];
            security: components["schemas"]["SettingsSecurity"];
            sampler: components["schemas"]["SettingsSampler"];
            logs: components["schemas"]["SettingsLogs"];
            /** Capabilities */
            capabilities: components["schemas"]["Capability"][];
        };
        /**
         * SettingsSampler
         * @description ``GET /settings`` 的 ``sampler`` 段：采样开关/窗口与落库计数。
         */
        SettingsSampler: {
            /** Enabled */
            enabled: boolean;
            /** Interval S */
            interval_s: number;
            /** Retention S */
            retention_s: number;
            /** Persist Retention S */
            persist_retention_s: number;
            /** Samples */
            samples: number;
            /** Persisted Samples */
            persisted_samples: number;
            /** Persist Errors */
            persist_errors: number;
        };
        /**
         * SettingsSecurity
         * @description ``GET /settings`` 的 ``security`` 段：Cookie/会话/口令策略与当前会话数。
         */
        SettingsSecurity: {
            /** Admin Username */
            admin_username: string;
            /** Cookie Name */
            cookie_name: string;
            /** Cookie Secure */
            cookie_secure: boolean;
            /** Session Ttl S */
            session_ttl_s: number;
            /** Min Password Len */
            min_password_len: number;
            /** Password Initialized */
            password_initialized: boolean;
            /** Active Sessions */
            active_sessions: number;
        };
        /**
         * StatsSample
         * @description 一条采样（``sampler.StatsSample.to_dict()`` 的逐字段镜像）。
         */
        StatsSample: {
            /** Ts Ms */
            ts_ms: number;
            /** Uptime Ms */
            uptime_ms: number;
            /** Captured Packets */
            captured_packets: number;
            /** Captured Bytes */
            captured_bytes: number;
            /** Matched Packets */
            matched_packets: number;
            /** Filtered Out Packets */
            filtered_out_packets: number;
            /** Accepted Packets */
            accepted_packets: number;
            /** Queue Drops */
            queue_drops: number;
            /** All Down Drops */
            all_down_drops: number;
            /** Captured Pps 1S */
            captured_pps_1s: number;
            /** Engine */
            engine: string;
            /** Engine State */
            engine_state: string;
            /** Engine Sent Packets */
            engine_sent_packets: number;
            /** Engine Send Errors */
            engine_send_errors: number;
            /** Engine Mtu Errors */
            engine_mtu_errors: number;
        };
        /**
         * SystemBffInfo
         * @description ``GET /system`` 的 ``bff`` 段：BFF 版本/阶段/契约/运行时长与探针地址。
         */
        SystemBffInfo: {
            /** Version */
            version: string;
            /** Phase */
            phase: string;
            /** Contract */
            contract: string;
            /** Uptime S */
            uptime_s: number;
            /** Probe Url */
            probe_url: string;
        };
        /**
         * SystemOverview
         * @description 本机 unit + 进程；任一环缺失只置 null 并 ``degraded=true``。
         */
        SystemOverview: {
            unit?: components["schemas"]["SystemUnit"] | null;
            process?: components["schemas"]["SystemProcess"] | null;
            /** Degraded */
            degraded: boolean;
        };
        /**
         * SystemProbeInfo
         * @description ``GET /system`` 的 ``probe`` 段：只取 health 里 UI 要用的四个字段。
         */
        SystemProbeInfo: {
            /** Available */
            available: boolean;
            /** Version */
            version?: string | null;
            /** Contract */
            contract?: string | null;
            /** Uptime Ms */
            uptime_ms?: number | null;
            /** Error */
            error?: {
                [key: string]: unknown;
            } | null;
        };
        /**
         * SystemProcess
         * @description ``/proc/<pid>/stat`` 的只读快照（sysinfo.ProcInfo）。
         */
        SystemProcess: {
            /** Pid */
            pid: number;
            /** State */
            state: string;
            /** Threads */
            threads: number;
            /** Rss Bytes */
            rss_bytes: number;
        };
        /**
         * SystemState
         * @description ``GET /system``：本机 unit/进程 + 探针版本 + BFF 自身信息，缺失只降级不 5xx。
         */
        SystemState: {
            /** Generated At Ms */
            generated_at_ms: number;
            bff: components["schemas"]["SystemBffInfo"];
            unit?: components["schemas"]["SystemUnit"] | null;
            process?: components["schemas"]["SystemProcess"] | null;
            /** Degraded */
            degraded: boolean;
            probe: components["schemas"]["SystemProbeInfo"];
        };
        /**
         * SystemUnit
         * @description ``systemctl show`` 的只读快照（sysinfo.UnitStatus）。
         */
        SystemUnit: {
            /** Unit */
            unit: string;
            /** Active State */
            active_state: string;
            /** Sub State */
            sub_state: string;
            /** Main Pid */
            main_pid: number;
            /** Restarts */
            restarts: number;
            /** Exec Main Start */
            exec_main_start: string;
        };
        /** ValidateBody */
        ValidateBody: {
            /** Content */
            content?: string | null;
            /** Revision */
            revision?: string | null;
        };
        /**
         * ValidateResponse
         * @description ``POST /config/validate``：probe 拒绝也是 200，用 ``valid=false`` 表达。
         */
        ValidateResponse: {
            /** Revision */
            revision: string;
            /** Valid */
            valid: boolean;
            /** Exit Code */
            exit_code: number;
            /** Stderr Tail */
            stderr_tail: string;
        };
        /** ValidationError */
        ValidationError: {
            /** Location */
            loc: (string | number)[];
            /** Message */
            msg: string;
            /** Error Type */
            type: string;
        };
        /**
         * VersionBff
         * @description ``GET /version`` 的 ``bff`` 段：BFF 自身版本/阶段/契约（无运行时长）。
         */
        VersionBff: {
            /** Version */
            version: string;
            /** Phase */
            phase: string;
            /** Contract */
            contract: string;
        };
        /**
         * VersionConnector
         * @description ``GET /version`` 的 ``connector`` 段：connector 版本尚未暴露，固定 null + 原因。
         */
        VersionConnector: {
            /** Version */
            version?: string | null;
            /** Reason */
            reason: string;
        };
        /**
         * VersionHelper
         * @description ``GET /version`` 的 ``helper`` 段：helper 的版本清单（helper ``version`` 动作）。
         *
         *     ``available=false``（socket 不在、超时、非法帧、helper 报错）时 ``version``/
         *     ``probe_version``/``upgrade_enabled`` 为 null，``error`` 带 code/message。
         *     ``probe_version`` 是 helper 跑 ``probe --version`` 的结果，查不到时也是 null，
         *     但那时 helper 本身可用（``available=true``）。
         */
        VersionHelper: {
            /** Available */
            available: boolean;
            /** Version */
            version?: string | null;
            /** Probe Version */
            probe_version?: string | null;
            /** Upgrade Enabled */
            upgrade_enabled?: boolean | null;
            /** Error */
            error?: {
                [key: string]: unknown;
            } | null;
        };
        /**
         * VersionProbe
         * @description ``GET /version`` 的 ``probe`` 段：探针可达性与 health 里的版本/契约。
         *
         *     ``reachable=false`` 时 ``version``/``contract`` 为 null，``error`` 带 code/message；
         *     探针不可达不算 5xx。
         */
        VersionProbe: {
            /** Reachable */
            reachable: boolean;
            /** Version */
            version?: string | null;
            /** Contract */
            contract?: string | null;
            /** Error */
            error?: {
                [key: string]: unknown;
            } | null;
        };
        /**
         * VersionResponse
         * @description ``GET /version``：BFF/probe/helper 三方版本；任何一方不可用仍是 200。
         */
        VersionResponse: {
            bff: components["schemas"]["VersionBff"];
            probe: components["schemas"]["VersionProbe"];
            helper: components["schemas"]["VersionHelper"];
            connector: components["schemas"]["VersionConnector"];
        };
    };
    responses: never;
    parameters: never;
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    healthz_api_ui_v1_healthz_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HealthzResponse"];
                };
            };
        };
    };
    login_api_ui_v1_auth_login_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["LoginBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SessionResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    bootstrap_api_ui_v1_auth_bootstrap_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["BootstrapBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SessionResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    logout_api_ui_v1_auth_logout_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SessionResponse"];
                };
            };
        };
    };
    session_info_api_ui_v1_auth_session_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SessionResponse"];
                };
            };
        };
    };
    overview_api_ui_v1_overview_get: {
        parameters: {
            query?: {
                since_ms?: number | null;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["OverviewResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    stats_api_ui_v1_stats_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        [key: string]: unknown;
                    };
                };
            };
        };
    };
    engines_api_ui_v1_engines_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        [key: string]: unknown;
                    };
                };
            };
        };
    };
    engine_check_api_ui_v1_engines_zeek_check_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        [key: string]: unknown;
                    };
                };
            };
        };
    };
    stats_history_api_ui_v1_stats_history_get: {
        parameters: {
            query?: {
                window?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HistoryResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    effective_config_api_ui_v1_config_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        [key: string]: unknown;
                    };
                };
            };
        };
    };
    read_draft_api_ui_v1_config_draft_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DraftResponse"];
                };
            };
        };
    };
    save_draft_api_ui_v1_config_draft_put: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["DraftBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DraftResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    validate_config_api_ui_v1_config_validate_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ValidateBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ValidateResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    apply_config_api_ui_v1_config_apply_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ApplyBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ApplyResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    list_revisions_api_ui_v1_config_revisions_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RevisionsResponse"];
                };
            };
        };
    };
    rollback_config_api_ui_v1_config_revisions__revision__rollback_post: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                revision: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RollbackBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RollbackResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    restart_probe_api_ui_v1_system_restart_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RestartResponse"];
                };
            };
        };
    };
    list_rules_api_ui_v1_rules_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RulesResponse"];
                };
            };
        };
    };
    create_rule_api_ui_v1_rules_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    [key: string]: unknown;
                };
            };
        };
        responses: {
            /** @description Successful Response */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RuleResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    export_rules_api_ui_v1_rules_export_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ExportDocument"];
                };
            };
        };
    };
    import_rules_api_ui_v1_rules_import_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ImportBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ImportResult"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    delete_rules_api_ui_v1_rules_delete_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["DeleteBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeleteResult"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    get_rule_api_ui_v1_rules__rule_id__get: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                rule_id: number;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RuleResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    update_rule_api_ui_v1_rules__rule_id__put: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                rule_id: number;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    [key: string]: unknown;
                };
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RuleResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    delete_rule_api_ui_v1_rules__rule_id__delete: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                rule_id: number;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeleteResult"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    logs_api_ui_v1_logs_get: {
        parameters: {
            query?: {
                limit?: number;
                level?: string | null;
                since?: string | null;
                q?: string | null;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["LogsResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    logs_stream_api_ui_v1_logs_stream_get: {
        parameters: {
            query?: {
                lines?: number;
                level?: string | null;
                since?: string | null;
                q?: string | null;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description SSE 流：每条日志一个 `data: {ts,level,unit,message}` 帧；无数据 15s 发 `: ping`；运行中失败发 `event: error` 后关闭。流内每 60s 复查会话（失效发 `event: error` + `unauthenticated`），且单条流最长 30min（到期发 `event: error` + `stream_expired` 后关闭，客户端重连即可）。 */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "text/event-stream": string;
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    read_settings_api_ui_v1_settings_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SettingsResponse"];
                };
            };
        };
    };
    change_password_api_ui_v1_settings_password_post: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PasswordChangeBody"];
            };
        };
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ChangePasswordResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    read_audit_api_ui_v1_audit_get: {
        parameters: {
            query?: {
                limit?: number;
                since_ms?: number | null;
                before_ts_ms?: number | null;
                before_id?: number | null;
                action?: string | null;
                result?: string | null;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AuditListResponse"];
                };
            };
            /** @description Validation Error */
            422: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["HTTPValidationError"];
                };
            };
        };
    };
    system_info_api_ui_v1_system_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SystemState"];
                };
            };
        };
    };
    version_info_api_ui_v1_version_get: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Successful Response */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["VersionResponse"];
                };
            };
        };
    };
}
