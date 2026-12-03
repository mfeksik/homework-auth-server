#include "auth.hpp"

#include <limits>
#include <stdexcept>

namespace auth
{
namespace core
{

void AuthManager::AddAdmin(
    std::string_view username,
    std::string_view password)
{
    for (const auto& entry : users_)
    {
        if (entry.second.isAdmin)
            throw std::logic_error("administrator already exists");
    }

    if (users_.find(std::string(username)) != users_.end())
        throw std::invalid_argument("user already exists");


    users_.emplace(
        std::string(username),
        User{std::string(password), true}
    );
}

SessionId AuthManager::Login(
    std::string_view username,
    std::string_view password)
{
    const auto userIt = users_.find(std::string(username));

    if (userIt == users_.end())
        throw std::runtime_error("user not found");


    if (userIt->second.password != password)
        throw std::runtime_error("invalid password");


    if (sessionIdExhausted_)
        throw std::overflow_error("session ID limit reached");


    const SessionId sessionId = nextSessionId_;

    sessions_.emplace(
        sessionId,
        Session{std::string(username)}
    );

    if (nextSessionId_ == std::numeric_limits<SessionId>::max())
        sessionIdExhausted_ = true;
    else
        ++nextSessionId_;

    return sessionId;
}

void AuthManager::Logout(SessionId sessionId)
{
    const auto erased = sessions_.erase(sessionId);

    if (erased == 0)
        throw std::runtime_error("session not found");
}

const Session& AuthManager::GetSession(SessionId sessionId) const
{
    const auto sessionIt = sessions_.find(sessionId);

    if (sessionIt == sessions_.end())
        throw std::runtime_error("session not found");

    return sessionIt->second;
}

void AuthManager::RequireAdmin(SessionId sessionId) const
{
    const Session& session = GetSession(sessionId);

    const auto userIt = users_.find(session.username);

    if (userIt == users_.end())
        throw std::runtime_error("session owner not found");

    if (!userIt->second.isAdmin)
        throw std::runtime_error("permission denied");
}

void AuthManager::AddUser(
    SessionId sessionId,
    std::string_view username,
    std::string_view password)
{
    RequireAdmin(sessionId);

    if (users_.find(std::string(username)) != users_.end())
        throw std::invalid_argument("user already exists");

    users_.emplace(
        std::string(username),
        User{std::string(password), false}
    );
}

void AuthManager::DeleteUser(
    SessionId sessionId,
    std::string_view username)
{
    RequireAdmin(sessionId);

    const auto userIt = users_.find(std::string(username));

    if (userIt == users_.end())
        throw std::runtime_error("user not found");

    if (userIt->second.isAdmin)
        throw std::logic_error("cannot delete administrator");

    for (auto sessionIt = sessions_.begin();
        sessionIt != sessions_.end();)
    {
        if (sessionIt->second.username == username)
            sessionIt = sessions_.erase(sessionIt);
        else
            ++sessionIt;
    }

    users_.erase(userIt);
}

} // namespace core
} // namespace auth
