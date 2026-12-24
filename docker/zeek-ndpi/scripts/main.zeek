@load base/frameworks/logging
@load base/protocols/conn

# The C++ tap writes these fields on the connection record during
# Connection::Done()/GetVal(), before connection_state_remove is dispatched.
redef record connection += {
	ndpi_master: string &optional;
	ndpi_app: string &optional;
	ndpi_category: string &optional;
	ndpi_confidence: string &optional;
	ndpi_guessed: bool &optional;
};

redef record Conn::Info += {
	ndpi_master: string &log &optional;
	ndpi_app: string &log &optional;
	ndpi_category: string &log &optional;
	ndpi_confidence: string &log &optional;
	ndpi_guessed: bool &log &optional;
};

# conn.log is written at priority -5, after this default-priority handler.
event connection_state_remove(c: connection)
	{
	if ( ! c?$conn )
		return;

	if ( c?$ndpi_master )
		c$conn$ndpi_master = c$ndpi_master;
	if ( c?$ndpi_app )
		c$conn$ndpi_app = c$ndpi_app;
	if ( c?$ndpi_category )
		c$conn$ndpi_category = c$ndpi_category;
	if ( c?$ndpi_confidence )
		c$conn$ndpi_confidence = c$ndpi_confidence;
	if ( c?$ndpi_guessed )
		c$conn$ndpi_guessed = c$ndpi_guessed;
	}
