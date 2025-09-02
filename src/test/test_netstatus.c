/* Copyright (c) 2025, The Tor Project, Inc. */
/* See LICENSE for licensing information */

#define CONFIG_PRIVATE
#define CONNECTION_PRIVATE

#include "app/config/config.h"
#include "core/mainloop/connection.h"
#include "core/mainloop/mainloop.h"
#include "core/mainloop/netstatus.h"
#include "core/or/connection_st.h"
#include "core/or/or.h"
#include "feature/relay/routermode.h"
#include "orconfig.h"
#include "test/log_test_helpers.h"
#include "test/test.h"
#include "test/test_connection.h"

#define TEST_IPV4_ADDR ("1.2.3.4")
#define TEST_IPV6_ADDR ("2002::abcd")

/* Stolen from src/test/test_helpers.c. */
static int mock_connection_connect_sockaddr_called = 0;
static int fake_socket_number = TEST_CONN_FD_INIT;

static int
mock_connection_connect_sockaddr(connection_t *conn,
                                 const struct sockaddr *sa,
                                 socklen_t sa_len,
                                 const struct sockaddr *bindaddr,
                                 socklen_t bindaddr_len,
                                 int *socket_error)
{
  (void)sa_len;
  (void)bindaddr;
  (void)bindaddr_len;

  tor_assert(conn);
  tor_assert(sa);
  tor_assert(socket_error);

  mock_connection_connect_sockaddr_called++;

  conn->s = fake_socket_number++;
  tt_assert(SOCKET_OK(conn->s));

 done:
  /* Fake "connected" status */
  return 1;
}

static or_options_t *mock_options = NULL;

static const or_options_t *
mock_get_options(void)
{
  tor_assert(mock_options);
  return mock_options;
}

/** Test if IPv6 connections are actually prevented when necessary. */
static void
test_netstatus_ipv6_disabled(void *arg)
{
  (void)arg;
  connection_t *conn = NULL;
  int socket_error, ret;
  mock_options = options_new();
  options_init(mock_options);

  MOCK(connection_connect_sockaddr, mock_connection_connect_sockaddr);
  MOCK(get_options, mock_get_options);

  tor_init_connection_lists();

  /*
   * Assumed default settings.
   */
  tt_int_op(mock_options->ClientUseIPv4, OP_EQ, 1);
  tt_int_op(mock_options->ClientUseIPv6, OP_EQ, 1);

  /*
   * By default we can attempt both IPv4 and IPv6 connections.
   */
  mock_connection_connect_sockaddr_called = 0;
  conn = connection_new(CONN_TYPE_OR, AF_INET);
  tor_addr_parse(&conn->addr, TEST_IPV4_ADDR);
  conn->port = 12345;
  ret = connection_connect(conn, TEST_IPV4_ADDR,
                           &conn->addr, conn->port, &socket_error);
  tt_int_op(ret, OP_EQ, 1);
  tt_int_op(mock_connection_connect_sockaddr_called, OP_EQ, 1);
  connection_free(conn);

  mock_connection_connect_sockaddr_called = 0;
  conn = connection_new(CONN_TYPE_OR, AF_INET6);
  tor_addr_parse(&conn->addr, TEST_IPV6_ADDR);
  conn->port = 12345;
  ret = connection_connect(conn, TEST_IPV6_ADDR,
                           &conn->addr, conn->port, &socket_error);
  tt_int_op(ret, OP_EQ, 1);
  tt_int_op(mock_connection_connect_sockaddr_called, OP_EQ, 1);
  connection_free(conn);

  /*
   * On clients, ClientUseIPv6 0 completely prohibits outbounds IPv6.
   */
  mock_options->ClientUseIPv6 = 0;
  tt_assert(!server_mode(mock_options));
  tt_assert(ipv6_is_completely_disabled());

  mock_connection_connect_sockaddr_called = 0;
  conn = connection_new(CONN_TYPE_OR, AF_INET);
  tor_addr_parse(&conn->addr, TEST_IPV4_ADDR);
  conn->port = 12345;
  ret = connection_connect(conn, TEST_IPV4_ADDR,
                           &conn->addr, conn->port, &socket_error);
  tt_int_op(ret, OP_EQ, 1);
  tt_int_op(mock_connection_connect_sockaddr_called, OP_EQ, 1);
  connection_free(conn);

  mock_connection_connect_sockaddr_called = 0;
  socket_error = 0;
  tor_capture_bugs_(1);
  setup_full_capture_of_logs(LOG_WARN);

  conn = connection_new(CONN_TYPE_OR, AF_INET6);
  tor_addr_parse(&conn->addr, TEST_IPV6_ADDR);
  conn->port = 12345;
  ret = connection_connect(conn, TEST_IPV6_ADDR,
                           &conn->addr, conn->port, &socket_error);
  tt_int_op(ret, OP_EQ, -1);
  tt_int_op(mock_connection_connect_sockaddr_called, OP_EQ, 0);
  tt_int_op(socket_error, OP_EQ, SOCK_ERRNO(EAFNOSUPPORT));
  expect_log_msg_containing("Outbounds IPv6 disabled, dropping");
  teardown_capture_of_logs();
  connection_free(conn);

  /*
   * Relays with ClientUseIPv6 0 can still make outbound connections,
   * e.g. extends and exits.
   */
  mock_options->ORPort_set = 1;
  tt_assert(server_mode(mock_options));
  tt_assert(!ipv6_is_completely_disabled());

  mock_connection_connect_sockaddr_called = 0;
  conn = connection_new(CONN_TYPE_OR, AF_INET6);
  tor_addr_parse(&conn->addr, TEST_IPV6_ADDR);
  conn->port = 12345;
  ret = connection_connect(conn, TEST_IPV6_ADDR,
                           &conn->addr, conn->port, &socket_error);
  tt_int_op(ret, OP_EQ, 1);
  tt_int_op(mock_connection_connect_sockaddr_called, OP_EQ, 1);
  connection_free(conn);

 done:
  UNMOCK(connection_connect_sockaddr);
  UNMOCK(get_options);

  or_options_free(mock_options);
  connection_free(conn);
  tor_end_capture_bugs_();
}

struct testcase_t netstatus_tests[] = {
  { "ipv6_disabled", test_netstatus_ipv6_disabled, TT_FORK, NULL, NULL },
  END_OF_TESTCASES
};

