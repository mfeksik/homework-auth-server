#pragma once

#include <atomic>
#include <string_view>

#include "auth.hpp"
#include "udp_session.hpp"
#include "udp_socket.hpp"

namespace auth
{
namespace server
{

class Server
{
public:
    Server(
        std::string_view adminUsername,
        std::string_view adminPassword,
        int port,
        const std::atomic<bool>& running
    );

    void Run();

private:
    void ProcessIncome();

private:
    const std::atomic<bool>& running_;
    core::AuthManager authManager_;
    UdpSocket socket_;
    UdpSession session_;
};

} // namespace server
} // namespace auth
