#include <stdio.h>
#include <stdlib.h>

#include "defs.h"

int main() {
  int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  struct sockaddr_in server_address = get_default();

  int bind_status =
      bind(s, (struct sockaddr*)(&server_address), sizeof(server_address));
  int listen_status = listen(s, 4);
  printf("got socket %d with bind status %d and listen status %d\n", s,
         bind_status, listen_status);

  if (bind_status || listen_status) return 1;
  struct sockaddr_in client_address;
  socklen_t len = sizeof(client_address);
  int accept_status = accept(s, (struct sockaddr*)(&client_address), &len);

  printf("accepted %d\n", accept_status);

  if (accept_status < 0) return 1;
  return send(accept_status, "hello\n", 6, 0) == 6 ? 0 : 1;
}
