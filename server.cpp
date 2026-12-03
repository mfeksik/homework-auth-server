#include <cerrno>
#include <charconv>
#include <cstddef>
#include <exception>
#include <iostream>

#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>

#include "server.hpp"
#include "command.hpp"

namespace auth
{
namespace server
{

namespace
{

std::string_view bytes_to_string(const UdpSession::Bytes& bytes)
{
    std::string_view str{reinterpret_cast<const char*>(bytes.data()),
        bytes.size()};
    str = str.substr(0, str.find_last_not_of(" \t\n\r\f\v") + 1);
    return str;
}

UdpSession::Bytes string_to_bytes(std::string_view str)
{
    UdpSession::Bytes bytes{};
    bytes.reserve(str.size());
    for (const auto c : str)
    {
        const auto byte{static_cast<std::byte>(static_cast<unsigned char>(c))};
        bytes.emplace_back(byte);
    }
    return bytes;
}

core::SessionId parse_session_id(std::string_view str)
{
    core::SessionId sessionId{};

    const auto result = std::from_chars(
        str.data(),
        str.data() + str.size(),
        sessionId
    );

    if (result.ec != std::errc{}
        || result.ptr != str.data() + str.size())
    {
        throw std::invalid_argument("invalid session ID");
    }

    return sessionId;
}

std::string process_command(
    std::string_view income,
    core::AuthManager& authManager)
{
    std::string answer{"not implemented\n"};

    try
    {
        Command command{income};
        const auto& vargs = command.GetArgs();
        if (std::holds_alternative<args::Login>(vargs))
        {
            const auto& args = std::get<args::Login>(vargs);

            const auto sessionId = authManager.Login(
                args.username,
                args.password
            );

            answer = std::to_string(sessionId) + '\n';
        }
        else if (std::holds_alternative<args::Logout>(vargs))
        {
            const auto& args = std::get<args::Logout>(vargs);

            const auto sessionId = parse_session_id(args.sessionId);

            authManager.Logout(sessionId);

            answer = "ok\n";
        }
        else if (std::holds_alternative<args::Adduser>(vargs))
        {
            const auto& args = std::get<args::Adduser>(vargs);

            const auto sessionId = parse_session_id(args.sessionId);

            authManager.AddUser(
                sessionId,
                args.username,
                args.password
            );

            answer = "ok\n";
        }
        else if (std::holds_alternative<args::Deluser>(vargs))
        {
            const auto& args = std::get<args::Deluser>(vargs);

            const auto sessionId = parse_session_id(args.sessionId);

            authManager.DeleteUser(
                sessionId,
                args.username
            );

            answer = "ok\n";
        }
    }
    catch (const std::exception& err)
    {
        answer = std::string("error: ") + err.what() + '\n';
    }

    return answer;
}

} // namespace

Server::Server(
    std::string_view adminUsername,
    std::string_view adminPassword,
    const int port,
    const std::atomic<bool>& running
) : running_(running), socket_(port), session_(socket_)
{
    authManager_.AddAdmin(adminUsername, adminPassword);

    std::cout << "Add administrator user '" << adminUsername << "/***'\n";
    std::cout << "Listening on port " << port << '\n';
}

void Server::Run()
{
    pollfd handlers[1] = {{socket_.Handler(), POLLIN, 0}};

    while (running_.load())
    {
        const int timeoutMs = 100;
        const int pollResult = poll(handlers, 1, timeoutMs);

        if (pollResult < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::runtime_error("failed to poll");
        }
        else if (pollResult == 0)
        {
            continue;
        }
        else if (handlers[0].revents & POLLIN)
        {
            ProcessIncome();
        }
    }
}

void Server::ProcessIncome()
{
    try
    {
        const auto incomeRaw{session_.Receive()};
        const auto income{bytes_to_string(incomeRaw)};
        const auto outcome{process_command(income, authManager_)};
        auto outcomeRaw{string_to_bytes(outcome)};
        session_.Reply(outcomeRaw);
    }
    catch (const std::exception& err)
    {
        std::cerr << "Error while processing income: " << err.what() << '\n';
    }
}

} // namespace server
} // namespace auth
