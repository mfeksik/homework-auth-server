#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace auth
{
namespace core
{

using SessionId = std::uint64_t;

struct User
{
    std::string password;
    bool isAdmin = false;
};

struct Session
{
    std::string username;
};

class AuthManager
{
public:
    void AddAdmin(std::string_view username, std::string_view password);

    SessionId Login(std::string_view username, std::string_view password);
    void Logout(SessionId sessionId);

    void AddUser(SessionId sessionId, std::string_view username,
        std::string_view password);
    void DeleteUser(SessionId sessionId, std::string_view username);

private:
    const Session& GetSession(SessionId sessionId) const;
    void RequireAdmin(SessionId sessionId) const;

private:
    std::unordered_map<std::string, User> users_;
    std::unordered_map<SessionId, Session> sessions_;

    SessionId nextSessionId_ = 1;
    bool sessionIdExhausted_ = false;
};

} // namespace core
} // namespace auth
