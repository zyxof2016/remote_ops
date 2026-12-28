-- 配合 schema.sql 在空测试库回放固定样例。没有实际消息投递，末尾回滚。
BEGIN;
SET LOCAL search_path = ops, pg_catalog;
SET LOCAL timezone = 'UTC';

INSERT INTO organizations(org_id,name) VALUES ('org_01','测试组织'),('org_02','其他组织');
INSERT INTO members(org_id,user_id) VALUES ('org_01','u_1'),('org_01','u_2'),('org_02','u_3');
INSERT INTO device_groups VALUES ('org_01','north','北区'),('org_02','north','北区');
INSERT INTO devices(device_id,org_id,group_id,owner_id,asset_code,name,target,state,version,created_at) VALUES
    ('edge_17','org_01','north','u_1','pump-01','一号水泵采集机','linux_arm64','enabled',7,'2025-12-01'),
    ('edge_18','org_02','north','u_3','pump-01','另一台采集机','linux_arm64','pending',1,'2025-12-01');
INSERT INTO device_credentials VALUES ('org_01','edge_17',2,'test-serial','active','2026-12-01','2025-12-31');
INSERT INTO deployments VALUES ('org_01','edge_17','deploy_42','linux_arm64','1.0.0','2025-12-31',NULL);
INSERT INTO device_latest VALUES ('org_01','edge_17',2,8,'conn_8','online',false,6,'2026-01-01 00:00:30',
    '{"config_version":3,"health":"unhealthy","service_revision":7}',12);
INSERT INTO metric_windows(org_id,device_id,window_start,config_version,window_s,summaries,received_at) VALUES
    ('org_01','edge_17','2026-01-01',3,30,
     '{"cpu_pct":{"":{"period_s":5,"slots":"111111","count":6,"stats":{"min":95,"max":99,"mean":95.67,"last":95}}}}',
     '2026-01-01 00:00:30');

-- 本例的告警来自服务异常，单个 CPU 窗口不足以触发持续超限。
INSERT INTO device_events VALUES ('org_01','edge_17','ev_71',2,71,'2026-01-01 00:00:20','2026-01-01 00:00:21',
    '{"origin":{"identity_epoch":2,"connect_seq":8,"connection_id":"conn_8"},"event_id":"ev_71","event_seq":71,
      "occurred_at":"2026-01-01T00:00:20Z","clock_trusted":true,"kind":"service_changed",
      "service":{"target":"collector","revision":7,"health":"unhealthy","checked_at":"2026-01-01T00:00:20Z"}}',
    '2026-01-01 00:00:21');
INSERT INTO alert_rules VALUES ('org_01','service_down',1,'active','{"target":"collector","health":"unhealthy"}');
INSERT INTO alert_instances(org_id,alert_id,device_id,rule_id,rule_version,dimension,severity,fired_at,ack_by,ack_at,version)
    VALUES ('org_01','al_71','edge_17','service_down',1,'collector','critical','2026-01-01 00:00:21','u_1','2026-01-01 00:00:32',2);
INSERT INTO alert_events VALUES
    ('org_01','al_71',1,'fired','2026-01-01 00:00:21','{"event_id":"ev_71"}'),
    ('org_01','al_71',2,'ack','2026-01-01 00:00:32','{"actor":"u_1"}');

INSERT INTO approvals VALUES ('org_01','ap_731','u_1','u_2','restart_service',
    '{"parameters":{"target":"collector"},"targets":[{"device_id":"edge_17","deployment_id":"deploy_42","device_version":7}]}',
    'INC-731','采集服务连续健康检查失败','approved','2026-01-01 00:02:35','2026-01-01 00:15:00',2);
INSERT INTO approval_items VALUES ('org_01','ap_731','item_1','edge_17','deploy_42','2026-01-01 00:00:39','op_73');
INSERT INTO device_operations VALUES ('org_01','op_73','edge_17','command','ap_731','item_1','conn_8',
    'reserved','2026-01-01 00:00:39',NULL,1);
INSERT INTO commands VALUES ('org_01','cmd_73','edge_17','op_73','restart_service','collector','conn_8',
    '2026-01-01 00:01:10','accepted','unknown',1);
INSERT INTO operation_events VALUES ('org_01','op_73',1,'accepted','{"command_id":"cmd_73"}','2026-01-01 00:00:39');
INSERT INTO audit_log VALUES ('org_01','audit_1','2026-01-01 00:00:39','u_1','edge_17','restart_service','accepted',
    'tr_73','{"approval_id":"ap_731","operation_id":"op_73","command_id":"cmd_73"}');

-- 预期被拒绝的写入各自回滚。若有任何一个被接受，整个样例失败。
DO $test$
BEGIN
    BEGIN
        UPDATE deployments SET org_id='org_02' WHERE deployment_id='deploy_42';
        RAISE EXCEPTION '跨组织部署被接受';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        UPDATE approvals SET reviewer=applicant WHERE approval_id='ap_731';
        RAISE EXCEPTION '自批被接受';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO device_events SELECT * FROM device_events WHERE event_id='ev_71';
        RAISE EXCEPTION '重复事件被接受';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO approvals SELECT org_id,'ap_732',applicant,reviewer,action,scope,ticket,reason,state,
            redeem_by,authorized_until,version FROM approvals WHERE approval_id='ap_731';
        INSERT INTO approval_items VALUES ('org_01','ap_732','item_2','edge_17','deploy_42','2026-01-01 00:00:41','op_74');
        INSERT INTO device_operations VALUES ('org_01','op_74','edge_17','command','ap_732','item_2','conn_8',
            'reserved','2026-01-01 00:00:41',NULL,1);
        RAISE EXCEPTION '同设备并发占用被接受';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
END
$test$;

INSERT INTO command_events VALUES ('org_01','edge_17','cmd_73',1,'2026-01-01 00:00:48',
    '{"origin":{"identity_epoch":2,"connect_seq":8,"connection_id":"conn_8"},"command_id":"cmd_73","event_seq":1,
      "occurred_at":"2026-01-01T00:00:48Z","state":"succeeded","health":"healthy","reason_code":"verified","instance_changed":true}');
UPDATE commands SET state='succeeded',health='healthy',version=version+1
    WHERE org_id='org_01' AND command_id='cmd_73' AND version=1;
UPDATE device_operations SET phase='closed',released_at='2026-01-01 00:00:49',version=version+1
    WHERE org_id='org_01' AND device_id='edge_17' AND operation_id='op_73' AND released_at IS NULL AND version=1;
INSERT INTO operation_events VALUES ('org_01','op_73',2,'closed','{"command_id":"cmd_73","event_seq":1}','2026-01-01 00:00:49');
INSERT INTO audit_log VALUES ('org_01','audit_2','2026-01-01 00:00:49','edge_17','edge_17','restart_service','succeeded',
    'tr_73','{"operation_id":"op_73","command_id":"cmd_73","event_seq":1}');

INSERT INTO device_events VALUES ('org_01','edge_17','ev_72',2,72,'2026-01-01 00:00:50','2026-01-01 00:00:51',
    '{"origin":{"identity_epoch":2,"connect_seq":8,"connection_id":"conn_8"},"event_id":"ev_72","event_seq":72,
      "occurred_at":"2026-01-01T00:00:50Z","clock_trusted":true,"kind":"service_changed",
      "service":{"target":"collector","revision":8,"health":"healthy","checked_at":"2026-01-01T00:00:50Z"}}',
    '2026-01-01 00:00:51');
UPDATE device_latest SET snapshot=snapshot || '{"health":"healthy","service_revision":8}',version=version+1
    WHERE org_id='org_01' AND device_id='edge_17' AND version=12;
UPDATE alert_instances SET recovered_at='2026-01-01 00:00:51',version=version+1
    WHERE org_id='org_01' AND alert_id='al_71' AND version=2;
INSERT INTO alert_events VALUES ('org_01','al_71',3,'recovered','2026-01-01 00:00:51','{"event_id":"ev_72"}');

SELECT c.command_id,c.state,o.phase,a.alert_id,a.recovered_at IS NOT NULL AS recovered
FROM commands c JOIN device_operations o USING (org_id,device_id,operation_id)
JOIN alert_instances a USING (org_id,device_id)
WHERE c.org_id='org_01' AND c.command_id='cmd_73' AND a.alert_id='al_71';
ROLLBACK;
