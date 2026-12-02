#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct request {
	struct nlmsghdr header;
	struct genlmsghdr generic;
	unsigned char attributes[256];
};

static void attribute(struct request *request, uint16_t type,
		      const void *value, uint16_t length)
{
	struct nlattr *entry = (void *)((char *)request + request->header.nlmsg_len);

	entry->nla_type = type;
	entry->nla_len = NLA_HDRLEN + length;
	memcpy((char *)entry + NLA_HDRLEN, value, length);
	request->header.nlmsg_len += NLA_ALIGN(entry->nla_len);
}

static int exchange(int descriptor, struct request *request, unsigned char *reply,
		    size_t capacity)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct nlmsghdr *header;
	ssize_t received;

	if (sendto(descriptor, request, request->header.nlmsg_len, 0,
		   (void *)&kernel, sizeof(kernel)) < 0)
		return -1;
	for (;;) {
		received = recv(descriptor, reply, capacity, 0);
		if (received < 0)
			return -1;
		for (header = (void *)reply; NLMSG_OK(header, received);
		     header = NLMSG_NEXT(header, received)) {
			unsigned int length = header->nlmsg_len;

			if (header->nlmsg_seq != request->header.nlmsg_seq)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error;

				if (header->nlmsg_len < NLMSG_LENGTH(sizeof(*error))) {
					errno = EPROTO;
					return -1;
				}
				error = NLMSG_DATA(header);
				if (error->error) {
					errno = -error->error;
					return -1;
				}
			}
			memmove(reply, header, length);
			return length;
		}
	}
}

int main(int count, char **arguments)
{
	struct request request = {
		.header = {
			.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN),
			.nlmsg_type = GENL_ID_CTRL,
			.nlmsg_flags = NLM_F_REQUEST,
			.nlmsg_seq = 1,
		},
		.generic = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 },
	};
	struct nl80211_sta_flag_update flags = {
		.mask = 1U << NL80211_STA_FLAG_AUTHORIZED,
	};
	struct timeval timeout = { .tv_sec = 3 };
	unsigned char reply[8192], address[6];
	unsigned int octets[6], interface_index;
	uint16_t family = 0;
	struct nlattr *entry;
	int descriptor, received, remaining, index;
	char trailing;

	if (count != 4 || (strcmp(arguments[3], "on") && strcmp(arguments[3], "off"))) {
		fprintf(stderr, "usage: %s AP_INTERFACE STATION_MAC on|off\n", arguments[0]);
		return 2;
	}
	if (sscanf(arguments[2], "%2x:%2x:%2x:%2x:%2x:%2x%c",
		   &octets[0], &octets[1], &octets[2], &octets[3], &octets[4],
		   &octets[5], &trailing) != 6)
		return 2;
	for (index = 0; index < 6; index++)
		address[index] = octets[index];
	if (address[0] & 1)
		return 2;
	interface_index = if_nametoindex(arguments[1]);
	if (!interface_index) {
		perror("interface");
		return 1;
	}
	descriptor = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (descriptor < 0) {
		perror("socket");
		return 1;
	}
	if (setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)))
		goto failure;
	attribute(&request, CTRL_ATTR_FAMILY_NAME, "nl80211", sizeof("nl80211"));
	received = exchange(descriptor, &request, reply, sizeof(reply));
	if (received < 0)
		goto failure;
	remaining = received - NLMSG_LENGTH(GENL_HDRLEN);
	entry = (void *)(reply + NLMSG_LENGTH(GENL_HDRLEN));
	while (remaining >= NLA_HDRLEN && entry->nla_len >= NLA_HDRLEN &&
	       entry->nla_len <= remaining) {
		if (entry->nla_type == CTRL_ATTR_FAMILY_ID &&
		    entry->nla_len == NLA_HDRLEN + sizeof(family))
			memcpy(&family, (char *)entry + NLA_HDRLEN, sizeof(family));
		remaining -= NLA_ALIGN(entry->nla_len);
		entry = (void *)((char *)entry + NLA_ALIGN(entry->nla_len));
	}
	if (!family) {
		errno = EPROTO;
		goto failure;
	}
	memset(&request, 0, sizeof(request));
	request.header.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	request.header.nlmsg_type = family;
	request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	request.header.nlmsg_seq = 2;
	request.generic.cmd = NL80211_CMD_SET_STATION;
	if (!strcmp(arguments[3], "on"))
		flags.set = flags.mask;
	attribute(&request, NL80211_ATTR_IFINDEX, &interface_index, sizeof(interface_index));
	attribute(&request, NL80211_ATTR_MAC, address, sizeof(address));
	attribute(&request, NL80211_ATTR_STA_FLAGS2, &flags, sizeof(flags));
	if (exchange(descriptor, &request, reply, sizeof(reply)) < 0)
		goto failure;
	close(descriptor);
	return 0;

failure:
	perror("nl80211");
	close(descriptor);
	return 1;
}
