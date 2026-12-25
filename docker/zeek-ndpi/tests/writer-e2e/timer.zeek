##! SPK-01 writer e2e timer.
##!
##! Creates one synthetic log stream that the connector routes as "dns" and
##! writes a record every tick_interval while Zeek runs on a live interface.
##! Used by writer_e2e.py to exercise reconnect and KAFKA_UNAVAILABLE
##! recovery in one long-lived process.
##!
##! The bundled ProbeWriter script is loaded for its option table and
##! filter_config(), but its default routes are disabled so the base
##! conn/http/dns/ssl/files streams keep their ASCII writers and do not
##! collide with this test stream's path.
##!
##! One real notice is raised as well, to prove notice.log stays on the
##! default ASCII writer and is never routed to the connector.

@load base/frameworks/notice
@load /opt/zeek-ndpi/scripts/probe-writer.zeek

module WriterE2E;

export {
	redef enum Log::ID += { LOG };

	redef enum Notice::Type += {
		Writer_E2E_Notice,
	};

	type Info: record {
		ts: time &log;
		seq: count &log;
		note: string &log &optional;
	};

	const tick_interval = 100msec &redef;
	const stream_name = "dns" &redef;

	## Writer options, overridable from the zeek command line. The e2e mounts
	## its temporary directory at /work, so these must not fall back to the
	## production /run/probe paths.
	const socket_path = "/run/probe/zeek-log.sock" &redef;
	const state_file = "/run/probe/egress/connector-state.json" &redef;
	const state_poll_ms = 100 &redef;
	const flush_timeout_ms = 2000 &redef;
	const audit_interval_ms = 5000 &redef;
}

redef ProbeWriter::enabled = F;

function writer_config(): table[string] of string
	{
	local config = ProbeWriter::filter_config();
	config["socket"] = socket_path;
	config["state_file"] = state_file;
	config["state_poll_ms"] = fmt("%d", state_poll_ms);
	config["flush_timeout_ms"] = fmt("%d", flush_timeout_ms);
	config["audit_interval_ms"] = fmt("%d", audit_interval_ms);
	return config;
	}

global counter: count = 0;

# schedule only accepts events (ScheduleExpr resolves an EventHandlerPtr), so
# this must be an event even though it is called on a timer.
event tick()
	{
	++counter;
	if ( counter == 5 )
		NOTICE([$note=Writer_E2E_Notice,
		        $msg="writer e2e notice must stay on the ASCII notice.log"]);
	Log::write(WriterE2E::LOG, [$ts=current_time(), $seq=counter, $note="tick"]);
	schedule tick_interval { tick() };
	}

event zeek_init() &priority=-20
	{
	Log::create_stream(WriterE2E::LOG, Log::Stream($columns=Info, $path=stream_name));

	if ( "default" in Log::get_filter_names(WriterE2E::LOG) )
		Log::remove_filter(WriterE2E::LOG, "default");

	if ( ! Log::add_filter(WriterE2E::LOG, Log::Filter(
	        $name="probe-uds",
	        $writer=Log::WRITER_PROBE_UDS,
	        $path=stream_name,
	        $config=writer_config())) )
		Reporter::error("WriterE2E: cannot attach PROBE_UDS writer");

	schedule tick_interval { tick() };
	}
