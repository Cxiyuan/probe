@load base/frameworks/logging
@load base/protocols/conn

redef record connection += {
	ndpi_m0_packets: count &default=0;
};

redef record Conn::Info += {
	ndpi_m0_packets: count &log &optional;
};

event connection_state_remove(c: connection)
	{
	if ( ! c?$conn )
		return;

	c$conn$ndpi_m0_packets = c$ndpi_m0_packets;
	}
