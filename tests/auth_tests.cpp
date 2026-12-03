#include <gtest/gtest.h>

#include "../auth.hpp"

#include <stdexcept>

using auth::core::AuthManager;

class AuthManagerTest : public ::testing::Test {
protected:
    AuthManager manager;

    void SetUp() override {
        manager.AddAdmin("admin", "admin-password");
    }
};

TEST_F(AuthManagerTest, AdminCanLogIn) {
    const auto sessionId = manager.Login("admin", "admin-password");

    EXPECT_NE(sessionId, 0);
}

TEST_F(AuthManagerTest, CannotAddSecondAdministrator) {
    EXPECT_THROW(
        manager.AddAdmin("another-admin", "password"),
        std::logic_error
    );
}

TEST_F(AuthManagerTest, EachLoginCreatesUniqueSession) {
    const auto firstSession = manager.Login("admin", "admin-password");
    const auto secondSession = manager.Login("admin", "admin-password");

    EXPECT_NE(firstSession, secondSession);
}

TEST_F(AuthManagerTest, LoginFailsForUnknownUser) {
    EXPECT_THROW(
        manager.Login("unknown", "password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, LoginFailsWithInvalidPassword) {
    EXPECT_THROW(
        manager.Login("admin", "wrong-password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, CanLogoutFromExistingSession) {
    const auto sessionId = manager.Login("admin", "admin-password");

    EXPECT_NO_THROW(manager.Logout(sessionId));
}

TEST_F(AuthManagerTest, LogoutFailsForInvalidSession) {
    EXPECT_THROW(
        manager.Logout(999),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, LoggedOutSessionCannotPerformActions) {
    const auto sessionId = manager.Login("admin", "admin-password");

    manager.Logout(sessionId);

    EXPECT_THROW(
        manager.AddUser(sessionId, "user", "user-password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, AdminCanAddUserAndUserCanLogIn) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");

    const auto userSession = manager.Login("user", "user-password");

    EXPECT_NE(userSession, 0);
}

TEST_F(AuthManagerTest, CannotAddUserWithExistingUsername) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");

    EXPECT_THROW(
        manager.AddUser(adminSession, "user", "another-password"),
        std::invalid_argument
    );
}

TEST_F(AuthManagerTest, NonAdminCannotAddUsers) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");

    const auto userSession = manager.Login("user", "user-password");

    EXPECT_THROW(
        manager.AddUser(userSession, "another-user", "password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, InvalidSessionCannotAddUsers) {
    EXPECT_THROW(
        manager.AddUser(999, "user", "user-password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, AdminCanDeleteUser) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");

    manager.DeleteUser(adminSession, "user");

    EXPECT_THROW(
        manager.Login("user", "user-password"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, CannotDeleteUnknownUser) {
    const auto adminSession = manager.Login("admin", "admin-password");

    EXPECT_THROW(
        manager.DeleteUser(adminSession, "unknown"),
        std::runtime_error
    );
}

TEST_F(AuthManagerTest, CannotDeleteAdministrator) {
    const auto adminSession = manager.Login("admin", "admin-password");

    EXPECT_THROW(
        manager.DeleteUser(adminSession, "admin"),
        std::logic_error
    );
}

TEST_F(AuthManagerTest, NonAdminCannotDeleteUsers) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");
    manager.AddUser(adminSession, "another-user", "another-password");

    const auto userSession = manager.Login("user", "user-password");

    EXPECT_THROW(
        manager.DeleteUser(userSession, "another-user"),
        std::runtime_error
    );

    EXPECT_NO_THROW(
        manager.Login("another-user", "another-password")
    );
}

TEST_F(AuthManagerTest, DeletingUserInvalidatesTheirSessions) {
    const auto adminSession = manager.Login("admin", "admin-password");

    manager.AddUser(adminSession, "user", "user-password");

    const auto userSession = manager.Login("user", "user-password");

    manager.DeleteUser(adminSession, "user");

    EXPECT_THROW(
        manager.Logout(userSession),
        std::runtime_error
    );
}
