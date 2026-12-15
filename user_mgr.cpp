/*
// Copyright (c) 2018 Intel Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
*/

#include "config.h"

#include "user_mgr.hpp"

#include "file.hpp"
#include "shadowlock.hpp"
#include "users.hpp"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <grp.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <nss.h>
#include <pwd.h>
#include <shadow.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <boost/algorithm/string/split.hpp>
#include <boost/filesystem.hpp>
#include <boost/interprocess/sync/file_lock.hpp>
#include <nlohmann/json.hpp>
#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <phosphor-logging/lg2.hpp>
#include <xyz/openbmc_project/Common/error.hpp>
#include <xyz/openbmc_project/User/Common/error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <numeric>
#include <optional>
#include <regex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>
#define MAX_USER_NAME_LEN 255
std::unordered_map<std::string, VerifyOTP_T> userOTPs;
namespace phosphor
{
namespace user
{

static constexpr const char* passwdFileName = "/etc/passwd";
static constexpr size_t ipmiMaxUserNameLen = 16;
static constexpr size_t systemMaxUserNameLen = 100;
static constexpr const char* grpSsh = "ssh";
static constexpr int success = 0;
static constexpr int failure = -1;
static constexpr long secondsPerDay = 60 * 60 * 24;

const char* mailService = "xyz.openbmc_project.mail";
const char* mailObjpath = "/xyz/openbmc_project/mail/alert";
const char* mailIfc = "xyz.openbmc_project.mail.alert";
const char* mailMethod = "ForgotPassSendMail";

uint8_t maxPasswdLength = MAX_PASSWORD_LENGTH;
// pam modules related
static constexpr const char* minPasswdLenProp = "minlen";
static constexpr const char* remOldPasswdCount = "remember";
static constexpr const char* maxFailedAttempt = "deny";
static constexpr const char* unlockTimeout = "unlock_time";
static constexpr const char* minClass = "minclass";
static constexpr const char* maxRepeat = "maxrepeat";
static constexpr const char* maxClassRepeat = "maxclassrepeat";
static constexpr const char* maxSequence = "maxsequence";
static constexpr const char* defaultFaillockConfigFile =
    "/etc/security/faillock.conf";
static constexpr const char* defaultPWHistoryConfigFile =
    "/etc/security/pwhistory.conf";
static constexpr const char* defaultPWQualityConfigFile =
    "/etc/security/pwquality.conf";
constexpr const char* pamCommonAuthConf = "/etc/pam.d/common-auth";
constexpr const char* pamCommonAccountConf = "/etc/pam.d/common-account";
constexpr const char* ipmiUserDataFile = "/var/lib/ipmi/ipmi_user.json";
constexpr const char* ipmiUserDataBackupFile =
    "/var/lib/ipmi/ipmi_user_backup.json";

typedef struct
{
    uint8_t pamSequenceNo;
    std::string pamModuleName;
} pamReorder;

typedef enum nss_status (*getRadiusUserInfoType)(
    char* name, struct passwd* pwd, char* buffer, size_t buflen, int* errnop);
struct privilageStruct
{
    int privNum;
    char privStr[16];
};

struct InterfaceInfo
{
    uint8_t channelNumber;
    std::vector<std::string> ipv4List;
    std::vector<std::string> ipv6List;
};

const pamReorder pamReorderStruct[maxPamReorderModule] = {
    {1, "pam_unix.so"}, {2, "pam_ldap.so"}, {3, "pam_radius.so"}};

enum privMgrLevel
{
    PRIV_ADMIN,
    PRIV_OPERATOR,
    PRIV_USER,
    PRIV_NOACCESS
};
enum complexityLevel
{
    DISABLED,
    LOW,
    MEDIUM,
    HIGH
};
const std::string complexityLevel[] = {"Disabled", "Low", "Medium", "High"};

// Object Manager related
static constexpr const char* ldapMgrObjBasePath =
    "/xyz/openbmc_project/user/ldap";

// Object Mapper related
static constexpr const char* objMapperService =
    "xyz.openbmc_project.ObjectMapper";
static constexpr const char* objMapperPath =
    "/xyz/openbmc_project/object_mapper";
static constexpr const char* objMapperInterface =
    "xyz.openbmc_project.ObjectMapper";

using namespace phosphor::logging;
using InsufficientPermission =
    sdbusplus::xyz::openbmc_project::Common::Error::InsufficientPermission;
using InternalFailure =
    sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using InvalidArgument =
    sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using UserNameExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameExists;
using UserNameDoesNotExist =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameDoesNotExist;
using UserNameGroupFail =
    sdbusplus::xyz::openbmc_project::User::Common::Error::UserNameGroupFail;
using NoResource =
    sdbusplus::xyz::openbmc_project::User::Common::Error::NoResource;
using Argument = xyz::openbmc_project::Common::InvalidArgument;
using GroupNameExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameExists;
using NotAllowed = sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using Reason = xyz::openbmc_project::Common::NotAllowed::REASON;
using GroupNameDoesNotExists =
    sdbusplus::xyz::openbmc_project::User::Common::Error::GroupNameDoesNotExist;
using UserProperty =
    sdbusplus::common::xyz::openbmc_project::user::Manager::UserProperty;

namespace
{
constexpr auto mfaConfPath = "/var/lib/usr_mgr.conf";
// The hardcoded groups in OpenBMC projects
#if defined FEATURE_OEM_PRIV && defined FEATURE_SNMP_TRAPV3
constexpr std::array<const char*, 8> predefinedGroups = {
    "web",         "redfish",           "ipmi",  "ssh",
    "hostconsole", "redfish-hostiface", "media", "snmp"};
#elif defined FEATURE_OEM_PRIV
constexpr std::array<const char*, 7> predefinedGroups = {
    "web",         "redfish",           "ipmi", "ssh",
    "hostconsole", "redfish-hostiface", "media"};
#elif defined FEATURE_SNMP_TRAPV3
constexpr std::array<const char*, 7> predefinedGroups = {
    "web",         "redfish",           "ipmi", "ssh",
    "hostconsole", "redfish-hostiface", "snmp"};

#else
constexpr std::array<const char*, 6> predefinedGroups = {
    "web", "redfish", "ipmi", "ssh", "hostconsole", "redfish-hostiface"};
#endif

// These prefixes are for Dynamic Redfish authorization. See
// https://github.com/openbmc/docs/blob/master/designs/redfish-authorization.md

// Base role and base privileges are added by Redfish implementation (e.g.,
// BMCWeb) at compile time
constexpr std::array<const char*, 4> allowedGroupPrefix = {
    "openbmc_rfr_",  // OpenBMC Redfish Base Role
    "openbmc_rfp_",  // OpenBMC Redfish Base Privileges
    "openbmc_orfr_", // OpenBMC Redfish OEM Role
    "openbmc_orfp_", // OpenBMC Redfish OEM Privileges
};

void checkAndThrowsForGroupChangeAllowed(const std::string& groupName)
{
    bool allowed = false;
    for (std::string_view prefix : allowedGroupPrefix)
    {
        if (groupName.starts_with(prefix))
        {
            allowed = true;
            break;
        }
    }
    if (!allowed)
    {
        lg2::error("Group name '{GROUP}' is not in the allowed list", "GROUP",
                   groupName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("Group Name"),
                              Argument::ARGUMENT_VALUE(groupName.c_str()));
    }
}

long currentDate()
{
    const auto date = std::chrono::duration_cast<std::chrono::days>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();

    if (date > std::numeric_limits<long>::max())
    {
        return std::numeric_limits<long>::max();
    }

    if (date < std::numeric_limits<long>::min())
    {
        return std::numeric_limits<long>::min();
    }

    return date;
}

uint64_t daysToSeconds(const uint64_t days)
{
    const uint64_t dateSeconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::days{days})
            .count();

    return dateSeconds;
}

uint64_t secondsToDays(const uint64_t seconds)
{
    const uint64_t dateDays = seconds / secondsPerDay;

    return dateDays;
}

} // namespace

std::string getCSVFromVector(std::span<const std::string> vec)
{
    if (vec.empty())
    {
        return "";
    }
    return std::accumulate(std::next(vec.begin()), vec.end(), vec[0],
                           [](std::string&& val, std::string_view element) {
                               val += ',';
                               val += element;
                               return val;
                           });
}

bool removeStringFromCSV(std::string& csvStr, const std::string& delStr)
{
    std::string::size_type delStrPos = csvStr.find(delStr);
    if (delStrPos != std::string::npos)
    {
        // need to also delete the comma char
        if (delStrPos == 0)
        {
            csvStr.erase(delStrPos, delStr.size() + 1);
        }
        else
        {
            csvStr.erase(delStrPos - 1, delStr.size() + 1);
        }
        return true;
    }
    return false;
}

void generateRandomNumber(unsigned char* randomNumber, int len)
{
    const size_t BUF_SIZE = 10240;
    unsigned char buf[BUF_SIZE] = {0};
    std::ifstream rand_file("/dev/random", std::ios::in | std::ios::binary);
    if (!rand_file)
    {
        log<level::ERR>("Failed to open /dev/random");
        return;
    }

    // Read BUF_SIZE bytes from /dev/random
    rand_file.read(reinterpret_cast<char*>(buf), BUF_SIZE);
    if (!rand_file)
    {
        log<level::ERR>("Failed to read enough bytes from /dev/random");
        return;
    }

    rand_file.close();
    RAND_seed(buf, BUF_SIZE);
    if (RAND_bytes(randomNumber, len) < 1)
    {
        return;
    }
    return;
}

void onTimerTick([[maybe_unused]] uint64_t expirations)
{
    for (auto& [username, otpEntry] : userOTPs)
    {
        if (otpEntry.timervalue > 0)
        {
            otpEntry.timervalue--;
            if (otpEntry.timervalue == 0)
                memset(otpEntry.OTP, 0, sizeof(otpEntry.OTP));
        }
    }
}

void setupTimer(boost::asio::io_context& io)
{
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (tfd == -1)
    {
        std::cerr << "Failed to create timerfd: " << strerror(errno)
                  << std::endl;
        return;
    }

    itimerspec timerSpec{};
    timerSpec.it_value.tv_sec = 1;
    timerSpec.it_interval.tv_sec = 1;

    if (timerfd_settime(tfd, 0, &timerSpec, nullptr) == -1)
    {
        std::cerr << "Failed to set timer: " << strerror(errno) << std::endl;
        close(tfd);
        return;
    }

    auto timerStream =
        std::make_shared<boost::asio::posix::stream_descriptor>(io, tfd);
    auto buffer = std::make_shared<uint64_t>(0);

    // Create a shared_ptr to the handler function to avoid circular reference
    // issues
    auto handler = std::make_shared<std::function<void()>>();

    *handler = [timerStream, buffer, handler]() {
        timerStream->async_read_some(
            boost::asio::buffer(buffer.get(), sizeof(uint64_t)),
            [timerStream, buffer, handler](const boost::system::error_code& ec,
                                           std::size_t /*bytes_transferred*/) {
                if (!ec)
                {
                    onTimerTick(*buffer);
                    (*handler)(); // Re-arm the handler
                }
                else
                {
                    std::cerr
                        << "Timer read error: " << ec.message() << std::endl;
                }
            });
    };

    (*handler)(); // Start the first async read
}

bool compareStringWithBytes(const std::string& str,
                            const unsigned char val[otpFixedLen])
{
    // Enforce exact OTP length match
    if (str.size() != otpFixedLen)
    {
        return false;
    }

    for (size_t i = 0; i < otpFixedLen; ++i)
    {
        if (static_cast<unsigned char>(str[i]) != val[i])
        {
            return false;
        }
    }

    return true;
}

bool UserMgr::isUserExist(const std::string& userName) const
{
    if (userName.empty())
    {
        lg2::error("User name is empty");
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Null"));
    }
    if (usersList.find(userName) == usersList.end())
    {
        return false;
    }
    return true;
}
bool UserMgr::isDefaultUser(const std::string& userName)
{
    struct group* grpIpmi = getgrnam("ipmi");
    std::string defaultUser =
        (grpIpmi && grpIpmi->gr_mem) ? grpIpmi->gr_mem[0] : "";
    if (userName == defaultUser)
    {
        return true;
    }
    return false;
}

void UserMgr::throwForUserDoesNotExist(const std::string& userName) const
{
    if (!isUserExist(userName))
    {
        lg2::error("User '{USERNAME}' does not exist", "USERNAME", userName);
        elog<UserNameDoesNotExist>();
    }
}

void UserMgr::checkAndThrowForDisallowedGroupCreation(
    const std::string& groupName)
{
    if (groupName.size() > maxSystemGroupNameLength ||
        !std::regex_match(groupName.c_str(),
                          std::regex("[a-zA-Z_][a-zA-Z_0-9]*")))
    {
        lg2::error("Invalid group name '{GROUP}'", "GROUP", groupName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("Group Name"),
                              Argument::ARGUMENT_VALUE(groupName.c_str()));
    }
    checkAndThrowsForGroupChangeAllowed(groupName);
}

void UserMgr::throwForUserExists(const std::string& userName)
{
    if (isUserExist(userName))
    {
        lg2::error("User '{USERNAME}' already exists", "USERNAME", userName);
        elog<UserNameExists>();
    }
}

void UserMgr::throwForUserNameConstraints(
    const std::string& userName, const std::vector<std::string>& groupNames)
{
    if (std::find(groupNames.begin(), groupNames.end(), "ipmi") !=
        groupNames.end())
    {
        if (userName.length() > ipmiMaxUserNameLen)
        {
            lg2::error("User '{USERNAME}' exceeds IPMI username length limit "
                       "({LENGTH} > {LIMIT})",
                       "USERNAME", userName, "LENGTH", userName.length(),
                       "LIMIT", ipmiMaxUserNameLen);
            elog<UserNameGroupFail>(
                xyz::openbmc_project::User::Common::UserNameGroupFail::REASON(
                    "IPMI length"));
        }
    }
    if (userName.length() > systemMaxUserNameLen)
    {
        lg2::error("User '{USERNAME}' exceeds system username length limit "
                   "({LENGTH} > {LIMIT})",
                   "USERNAME", userName, "LENGTH", userName.length(), "LIMIT",
                   systemMaxUserNameLen);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Invalid length"));
    }
    if (!std::regex_match(userName.c_str(),
                          std::regex("^[a-zA-Z0-9_*]{1,16}$")))
    {
        lg2::error("Invalid username '{USERNAME}'", "USERNAME", userName);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("User name"),
                              Argument::ARGUMENT_VALUE("Invalid data"));
    }
}

void UserMgr::throwForMaxGrpUserCount(
    const std::vector<std::string>& groupNames)
{
    if (std::find(groupNames.begin(), groupNames.end(), "ipmi") !=
        groupNames.end())
    {
        if (getIpmiUsersCount() >= ipmiMaxUsers)
        {
            lg2::error("IPMI user limit reached");
            elog<NoResource>(
                xyz::openbmc_project::User::Common::NoResource::REASON(
                    "IPMI user limit reached"));
        }
    }
    else
    {
        if (usersList.size() > 0 && (usersList.size() - getIpmiUsersCount()) >=
                                        (maxSystemUsers - ipmiMaxUsers))
        {
            lg2::error("Non-ipmi User limit reached");
            elog<NoResource>(
                xyz::openbmc_project::User::Common::NoResource::REASON(
                    "Non-ipmi user limit reached"));
        }
    }
    return;
}

void UserMgr::throwForInvalidPrivilege(const std::vector<std::string>& priv,
                                       std::string userName)
{
    std::vector<uint8_t> availableChannels = cachedAvailableChannels;
    if (priv.size() != availableChannels.size())
    {
        lg2::error(
            "Set user privilege size mismatch: expected {EXPECTED}, got {ACTUAL}",
            "EXPECTED", availableChannels.size(), "ACTUAL", priv.size());
        elog<InvalidArgument>(
            Argument::ARGUMENT_NAME("Set user privilege size mismatch"),
            Argument::ARGUMENT_VALUE(std::to_string(priv.size()).c_str()));
    }
    for (const auto& iterator : priv)
    {
        if (!iterator.empty() && iterator != "priv-noaccess" &&
            (std::find(privMgr.begin(), privMgr.end(), iterator) ==
             privMgr.end()))
        {
            lg2::error("Invalid privilege '{PRIVILEGE}'", "PRIVILEGE",
                       iterator);
            elog<InvalidArgument>(Argument::ARGUMENT_NAME("Privilege"),
                                  Argument::ARGUMENT_VALUE(iterator.c_str()));
        }
    }
    if (isDefaultUser(userName))
    {
        lg2::error("Access denied to modify user '{USER_NAME}'", "USER_NAME",
                   userName);
        elog<NotAllowed>(
            Reason("Property update is not allowed for default user"));
    }
}

void UserMgr::throwForInvalidUserChannelAccess(
    const std::vector<uint8_t>& channelAccess, std::string userName)
{
    std::vector<uint8_t> availableChannels = cachedAvailableChannels;
    if (channelAccess.size() != availableChannels.size())
    {
        lg2::error(
            "Channel count mismatch: expected '{EXPECTED}', got '{ACTUAL}'",
            "EXPECTED", availableChannels.size(), "ACTUAL",
            channelAccess.size());

        elog<InvalidArgument>(
            Argument::ARGUMENT_NAME("ChannelCountMismatch"),
            Argument::ARGUMENT_VALUE(
                std::to_string(channelAccess.size()).c_str()));
    }
    for (auto access : channelAccess)
    {
        if (access != 0 && access != 1)
        {
            lg2::error("Invalid channel access bit '{ACCESS}'", "ACCESS",
                       access);

            elog<InvalidArgument>(
                Argument::ARGUMENT_NAME("ChannelAccess"),
                Argument::ARGUMENT_VALUE(std::to_string(access).c_str()));
        }
    }

    if (isDefaultUser(userName))
    {
        lg2::error("Access denied to modify user '{USER_NAME}'", "USER_NAME",
                   userName);
        elog<NotAllowed>(
            Reason("Property update is not allowed for default user"));
    }
}

void UserMgr::throwForInvalidGroups(const std::vector<std::string>& groupNames)
{
    for (auto& group : groupNames)
    {
        if (std::find(groupsMgr.begin(), groupsMgr.end(), group) ==
            groupsMgr.end())
        {
            lg2::error("Invalid Group Name '{GROUPNAME}'", "GROUPNAME", group);
            elog<InvalidArgument>(Argument::ARGUMENT_NAME("GroupName"),
                                  Argument::ARGUMENT_VALUE(group.c_str()));
        }
    }
}
void UserMgr::throwForInvalidMailID(const std::string& smtpMailID)
{
    const std::regex pattern(
        R"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)");
    if ((!std::regex_match(smtpMailID, pattern)) || (smtpMailID.empty()))
    {
        lg2::error("Invalid Mail ID '{INVALIDMAILID}'", "INVALIDMAILID",
                   smtpMailID);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("SMTPMailID"),
                              Argument::ARGUMENT_VALUE(smtpMailID.c_str()));
    }
}

std::vector<std::string> UserMgr::readAllGroupsOnSystem()
{
    std::vector<std::string> allGroups = {predefinedGroups.begin(),
                                          predefinedGroups.end()};
    // rewinds to the beginning of the group database
    setgrent();
    struct group* gr = getgrent();
    while (gr != nullptr)
    {
        std::string group(gr->gr_name);
        for (std::string_view prefix : allowedGroupPrefix)
        {
            if (group.starts_with(prefix))
            {
                allGroups.push_back(gr->gr_name);
            }
        }
        gr = getgrent();
    }
    // close the group database
    endgrent();
    return allGroups;
}

void UserMgr::createUserImpl(const std::string& userName, UserCreateMap props)
{
    auto priv =
        std::get<std::vector<std::string>>(props[UserProperty::Privilege]);
    auto enabled = std::get<bool>(props[UserProperty::Enabled]);
    auto groupNames =
        std::get<std::vector<std::string>>(props[UserProperty::GroupNames]);
    auto userChannelAccess =
        std::get<std::vector<uint8_t>>(props[UserProperty::UserChannelAccess]);
    auto passwordExpiration = getDefaultPasswordExpiration();
    if (props.contains(UserProperty::PasswordExpiration))
        passwordExpiration =
            std::get<uint64_t>(props[UserProperty::PasswordExpiration]);

    throwForInvalidPrivilege(std::vector<std::string>{priv}, userName);
    throwForInvalidGroups(groupNames);
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserExists(userName);
    throwForUserNameConstraints(userName, groupNames);
    throwForInvalidUserChannelAccess(userChannelAccess, userName);
    throwForMaxGrpUserCount(groupNames);

    std::string groups = getCSVFromVector(groupNames);
    bool sshRequested = removeStringFromCSV(groups, grpSsh);

    // treat privilege as a group - This is to avoid using different file to
    // store the same.
    if (!priv.empty() && !priv[0].empty() && priv[0] != "priv-noaccess")
    {
        if (groups.size() != 0)
        {
            groups += ",";
        }
        groups += priv[0];
    }
    try
    {
        executeUserAdd(userName.c_str(), groups.c_str(), sshRequested, enabled);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to create new user '{USERNAME}'", "USERNAME",
                   userName);
        elog<InternalFailure>();
    }

    // Add the users object before sending out the signal
    sdbusplus::message::object_path tempObjPath(usersObjPath);
    tempObjPath /= userName;
    std::string userObj(tempObjPath);
    std::sort(groupNames.begin(), groupNames.end());
    usersList.emplace(
        userName, std::make_unique<phosphor::user::Users>(
                      bus, userObj.c_str(), groupNames, priv, userChannelAccess,
                      enabled, passwordExpiration, *this));
    serializer.store();
    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);

    return;
}

void UserMgr::createUser(std::string userName,
                         std::vector<std::string> groupNames,
                         std::vector<std::string> priv,
                         std::vector<uint8_t> userChannelAccess, bool enabled)
{
    UserCreateMap props;
    props[UserProperty::GroupNames] =
        std::vector<std::string>(std::move(groupNames));
    props[UserProperty::Privilege] = std::vector<std::string>(std::move(priv));
    props[UserProperty::UserChannelAccess] =
        std::vector<uint8_t>(std::move(userChannelAccess));
    props[UserProperty::Enabled] = enabled;

    createUserImpl(userName, props);
    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);
}

void UserMgr::deleteUserImpl(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    try
    {
        // Clear user fail records
        executeUserClearFailRecords(userName.c_str());

        executeUserDelete(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Delete User '{USERNAME}' failed", "USERNAME", userName);
        elog<InternalFailure>();
    }

    usersList.erase(userName);
    serializer.store();
    lg2::info("User '{USERNAME}' deleted successfully", "USERNAME", userName);
    return;
}

void UserMgr::deleteUser(std::string userName)
{
    throwForUserDoesNotExist(userName);
    deleteUserImpl(userName);
    lg2::info("User '{USERNAME}' deleted successfully", "USERNAME", userName);
}

void UserMgr::checkDeleteGroupConstraints(const std::string& groupName)
{
    if (std::find(groupsMgr.begin(), groupsMgr.end(), groupName) ==
        groupsMgr.end())
    {
        lg2::error("Group '{GROUP}' already exists", "GROUP", groupName);
        elog<GroupNameDoesNotExists>();
    }
    checkAndThrowsForGroupChangeAllowed(groupName);
}

void UserMgr::deleteGroup(std::string groupName)
{
    checkDeleteGroupConstraints(groupName);
    try
    {
        executeGroupDeletion(groupName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Failed to delete group '{GROUP}'", "GROUP", groupName);
        elog<InternalFailure>();
    }

    groupsMgr.erase(std::find(groupsMgr.begin(), groupsMgr.end(), groupName));
    UserMgrIface::allGroups(groupsMgr);
    lg2::info("Successfully deleted group '{GROUP}'", "GROUP", groupName);
}

void UserMgr::checkCreateGroupConstraints(const std::string& groupName)
{
    if (std::find(groupsMgr.begin(), groupsMgr.end(), groupName) !=
        groupsMgr.end())
    {
        lg2::error("Group '{GROUP}' already exists", "GROUP", groupName);
        elog<GroupNameExists>();
    }
    checkAndThrowForDisallowedGroupCreation(groupName);
    if (groupsMgr.size() >= maxSystemGroupCount)
    {
        lg2::error("Group limit reached");
        elog<NoResource>(xyz::openbmc_project::User::Common::NoResource::REASON(
            "Group limit reached"));
    }
}

void UserMgr::createGroup(std::string groupName)
{
    checkCreateGroupConstraints(groupName);
    try
    {
        executeGroupCreation(groupName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Failed to create group '{GROUP}'", "GROUP", groupName);
        elog<InternalFailure>();
    }
    groupsMgr.push_back(groupName);
    UserMgrIface::allGroups(groupsMgr);
}

void UserMgr::setPasswordExpired(std::string userName, bool isExpired)
{
    if (isExpired)
    {
        try
        {
            executeCmd("/usr/bin/chage", "--lastday", "0", userName.c_str());
        }
        catch (const InternalFailure& e)
        {
            log<level::ERR>("Unable to reset login failure counter");
            elog<InternalFailure>();
        }
    }
    else
    {
        constexpr long secondsPerDay = 60 * 60 * 24;
        std::string today =
            std::to_string(static_cast<long>(time(NULL)) / secondsPerDay);
        try
        {
            executeCmd("/usr/bin/chage", "--lastday", today.c_str(),
                       userName.c_str());
        }
        catch (const InternalFailure& e)
        {
            log<level::ERR>("Unable to reset login failure counter");
            elog<InternalFailure>();
        }
    }
}

bool objectExists(sdbusplus::bus::bus& bus, const std::string& service,
                  const std::string& objectPath)
{
    try
    {
        auto method = bus.new_method_call(service.c_str(), objectPath.c_str(),
                                          "org.freedesktop.DBus.Introspectable",
                                          "Introspect");

        auto reply = bus.call(method);
        std::string xml;
        reply.read(xml);

        return !xml.empty(); /* Object exists if introspection data is returned
                              */
    }
    catch (const sdbusplus::exception::SdBusError& e)
    {
        lg2::debug("objectExists failed for path {PATH}: {ERROR}", "PATH",
                   objectPath, "ERROR", e.what());
        return false;
    }
}

void UserMgr::renameSnmpUser(const std::string& userName,
                             const std::string& newUserName,
                             bool snmpAccessEnableStatus)
{
    constexpr const char* snmpBasePath =
        "/xyz/openbmc_project/snmp/UserManager/";
    std::string objPathOld = std::string(snmpBasePath) + userName;
    constexpr const char* service = "xyz.openbmc_project.Snmp.Conf";
    constexpr const char* propertyInterface =
        "xyz.openbmc_project.Snmp.UserManager";
    constexpr const char* createInterface =
        "xyz.openbmc_project.Snmp.UserManager.Create";
    constexpr const char* managerObjPath =
        "/xyz/openbmc_project/snmp/UserManager";
    constexpr const char* userObjPath = "/xyz/openbmc_project/user/";
    std::string newuserObjPath = std::string(userObjPath) + newUserName;
    bool isSnmpAccessStatusDisable = false;
    phosphor::user::Users* newUserRef = nullptr;

    if (!objectExists(bus, service, objPathOld))
    {
        lg2::info("SNMP user '{USER}' does not exist, skipping rename.", "USER",
                  userName);
        return;
    }

    std::map<std::string, std::variant<std::string>> propertyMap;

    try
    {
        const std::vector<std::string> propertyNames = {
            "Algorithm", "Encryption", "Password", "ReadWritePermission",
            "UserName"};

        for (const auto& property : propertyNames)
        {
            auto method =
                bus.new_method_call(service, objPathOld.c_str(),
                                    "org.freedesktop.DBus.Properties", "Get");
            method.append(propertyInterface, property);
            auto reply = bus.call(method);
            std::variant<std::string> value;
            reply.read(value);
            propertyMap[property] = value;
        }

        /* Delete old SNMP user object */
        auto deleteCall =
            bus.new_method_call(service, objPathOld.c_str(),
                                "xyz.openbmc_project.Object.Delete", "Delete");
        auto reply = bus.call(deleteCall);
        if (reply.is_method_error())
        {
            lg2::error("Failed to delete SNMP user object at {OBJPATH}: {ERR}",
                       "OBJPATH", objPathOld, "ERR",
                       reply.get_error()->message);
            return;
        }
        if (!snmpAccessEnableStatus)
        {
            isSnmpAccessStatusDisable = true;
            auto it = usersList.find(newUserName);
            if (it != usersList.end() && it->second)
            {
                newUserRef = it->second.get();
                newUserRef->snmpAccessEnableStatus(true);
            }
        }

        /* Create new SNMP user object */
        std::string password = std::get<std::string>(propertyMap["Password"]);
        std::string encryption =
            std::get<std::string>(propertyMap["Encryption"]);
        std::string algorithm = std::get<std::string>(propertyMap["Algorithm"]);
        std::string rwPermission =
            std::get<std::string>(propertyMap["ReadWritePermission"]);
        systemBus->async_method_call(
            [newUserName, isSnmpAccessStatusDisable,
             newUserRef](const boost::system::error_code& ec) {
                if (ec)
                {
                    lg2::error("SNMP user creation failed: {ERROR}", "ERROR",
                               ec.message());
                }
                else
                {
                    lg2::info("SNMP user '{USER}' successfully created.",
                              "USER", newUserName);
                }

                if (isSnmpAccessStatusDisable && newUserRef)
                {
                    newUserRef->snmpAccessEnableStatus(false);
                }
            },
            service, managerObjPath, createInterface, "Client", newUserName,
            password, encryption, algorithm, rwPermission);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Rename '{USERNAME}' to '{NEWUSERNAME}' failed", "USERNAME",
                   userName, "NEWUSERNAME", newUserName);
        elog<InternalFailure>();
    }
    catch (const std::exception& e)
    {
        lg2::error("SNMP user rename failed with exception: '{EXCEPTION}'",
                   "EXCEPTION", e.what());
        elog<InternalFailure>();
    }
}

void UserMgr::renameUser(std::string userName, std::string newUserName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    throwForUserExists(newUserName);
    throwForUserNameConstraints(newUserName,
                                usersList[userName].get()->userGroups());
    try
    {
        executeUserRename(userName.c_str(), newUserName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Rename '{USERNAME}' to '{NEWUSERNAME}' failed", "USERNAME",
                   userName, "NEWUSERNAME", newUserName);
        elog<InternalFailure>();
    }
    const auto& user = usersList[userName];
    std::vector<std::string> priv = user.get()->userPrivilege();
    std::vector<std::string> groupNames = user.get()->userGroups();
    bool enabled = user.get()->userEnabled();
    bool snmpAccessEnableStatus = user.get()->snmpAccessEnableStatus();
    std::string mailid = user.get()->smtpMailID();
    uint64_t passwordExpiration = user.get()->passwordExpiration();
    std::vector<uint8_t> channelAccess = user.get()->userChannelAccess();
    sdbusplus::message::object_path tempObjPath(usersObjPath);
    tempObjPath /= newUserName;
    std::string newUserObj(tempObjPath);
    // Special group 'ipmi' needs a way to identify user renamed, in order to
    // update encrypted password. It can't rely only on InterfacesRemoved &
    // InterfacesAdded. So first send out userRenamed signal.
    this->userRenamed(userName, newUserName);
    usersList.erase(userName);
    usersList.emplace(newUserName,
                      std::make_unique<phosphor::user::Users>(
                          bus, newUserObj.c_str(), groupNames, priv,
                          channelAccess, enabled, passwordExpiration, *this));

    auto& newUserRef = usersList.at(newUserName);
    newUserRef->snmpAccessEnableStatus(snmpAccessEnableStatus);
    if (!mailid.empty())
    {
        newUserRef->smtpMailID(mailid);
    }
    /* If the user is named and identified as an SNMP user, it also needs to be
     * renamed */
    renameSnmpUser(userName, newUserName, snmpAccessEnableStatus);
    return;
}

int UserMgr::updatePasswordPolicy(const std::string value)
{
    std::string valueStr;
    int retval = 0;
    uint8_t complexLvl, policy = 0xff;

    // check if password policy level is supported
    for (complexLvl = 0; complexLvl <= HIGH; complexLvl++)
    {
        if (value.compare(complexityLevel[complexLvl]) == 0)
        {
            policy = complexLvl;
            break;
        }
    }

    if (policy == 0xff)
    {
        log<level::ERR>("Unable to get passwordPolicyComplexity");
        elog<InvalidArgument>(
            Argument::ARGUMENT_NAME("passwordPolicyComplexity"),
            Argument::ARGUMENT_VALUE(value.c_str()));
        return failure;
    }

    if (policy == DISABLED)
    {
        retval = setPamModuleConfValue(pwQualityConfigFile, minClass, "0");
    }
    else if (policy == LOW)
    {
        retval = setPamModuleConfValue(pwQualityConfigFile, minClass, "3");
    }
    else
    {
        retval = setPamModuleConfValue(pwQualityConfigFile, minClass, "4");
    }

    if (policy == HIGH)
    {
        retval =
            setPamModuleConfValue(pwQualityConfigFile, maxClassRepeat, "3");
        retval = setPamModuleConfValue(pwQualityConfigFile, maxSequence, "2");
    }
    else
    {
        retval =
            setPamModuleConfValue(pwQualityConfigFile, maxClassRepeat, "0");
        retval = setPamModuleConfValue(pwQualityConfigFile, maxSequence, "0");
    }

    return retval;
}

void UserMgr::updateGroupsAndPriv(const std::string& userName,
                                  std::vector<std::string> groupNames,
                                  const std::vector<std::string>& priv)
{
    throwForInvalidPrivilege(priv, userName);
    throwForInvalidGroups(groupNames);
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    const std::vector<std::string>& oldGroupNames =
        usersList[userName].get()->userGroups();
    std::vector<std::string> groupDiff;
    // Note: already dealing with sorted group lists.
    std::set_symmetric_difference(oldGroupNames.begin(), oldGroupNames.end(),
                                  groupNames.begin(), groupNames.end(),
                                  std::back_inserter(groupDiff));
    if (std::find(groupDiff.begin(), groupDiff.end(), "ipmi") !=
        groupDiff.end())
    {
        throwForUserNameConstraints(userName, groupNames);
        throwForMaxGrpUserCount(groupNames);
    }

    std::string groups = getCSVFromVector(groupNames);
    bool sshRequested = removeStringFromCSV(groups, grpSsh);

    // treat privilege as a group - This is to avoid using different file to
    // store the same.
    if (!priv.empty() && !priv[0].empty() && priv[0] != "priv-noaccess")
    {
        if (groups.size() != 0)
        {
            groups += ",";
        }
        groups += priv[0];
    }
    try
    {
        executeUserModify(userName.c_str(), groups.c_str(), sshRequested);
    }
    catch (const InternalFailure& e)
    {
        lg2::error(
            "Unable to modify user privilege / groups for user '{USERNAME}'",
            "USERNAME", userName);
        elog<InternalFailure>();
    }

    std::sort(groupNames.begin(), groupNames.end());
    usersList[userName]->setUserGroups(groupNames);
    usersList[userName]->setUserPrivilege(priv);
    lg2::info("User '{USERNAME}' groups / privilege updated successfully",
              "USERNAME", userName);
}

uint8_t UserMgr::minPasswordLength(uint8_t value)
{
    if (value == AccountPolicyIface::minPasswordLength())
    {
        return value;
    }
    if (value < minPasswdLength || value > maxPasswdLength)
    {
        std::string valueStr = std::to_string(value);
        lg2::error("Attempting to set minPasswordLength to {VALUE}, less than "
                   "{MINPASSWORDLENGTH} or greater than {MAXPASSWORDLENGTH}",
                   "VALUE", value, "MINPASSWORDLENGTH", minPasswdLength,
                   "MAXPASSWORDLENGTH", maxPasswdLength);
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("minPasswordLength"),
                              Argument::ARGUMENT_VALUE(valueStr.data()));
    }
    if (setPamModuleConfValue(pwQualityConfigFile, minPasswdLenProp,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set minPasswordLength to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::minPasswordLength(value);
}

uint8_t UserMgr::rememberOldPasswordTimes(uint8_t value)
{
    if (value == AccountPolicyIface::rememberOldPasswordTimes())
    {
        return value;
    }
    if (setPamModuleConfValue(pwHistoryConfigFile, remOldPasswdCount,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set rememberOldPasswordTimes to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::rememberOldPasswordTimes(value);
}

uint16_t UserMgr::maxLoginAttemptBeforeLockout(uint16_t value)
{
    if (value == AccountPolicyIface::maxLoginAttemptBeforeLockout())
    {
        return value;
    }
    if (setPamModuleConfValue(faillockConfigFile, maxFailedAttempt,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set maxLoginAttemptBeforeLockout to {VALUE}",
                   "VALUE", value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::maxLoginAttemptBeforeLockout(value);
}

std::string UserMgr::passwordPolicyComplexity(std::string value)
{
    if (value.compare(AccountPolicyIface::passwordPolicyComplexity()) == 0)
    {
        return value;
    }

    if (updatePasswordPolicy(value) != success)
    {
        log<level::ERR>("Failed to update password Policy");
        elog<InternalFailure>();
    }
    return AccountPolicyIface::passwordPolicyComplexity(value);
}

uint32_t UserMgr::accountUnlockTimeout(uint32_t value)
{
    if (value == AccountPolicyIface::accountUnlockTimeout())
    {
        return value;
    }
    if (setPamModuleConfValue(faillockConfigFile, unlockTimeout,
                              std::to_string(value)) != success)
    {
        lg2::error("Unable to set accountUnlockTimeout to {VALUE}", "VALUE",
                   value);
        elog<InternalFailure>();
    }
    return AccountPolicyIface::accountUnlockTimeout(value);
}

bool UserMgr::otpGeneration(std::string userName)
{
    unsigned char randomNumber = 0;
    constexpr char numbers[numberCount] = "0123456789";
    const char* primaryMailIfc = "xyz.openbmc_project.mail.alert.primary";
    const char* secondaryMailIfc = "xyz.openbmc_project.mail.alert.secondary";
    bool primaryEnable = false;
    bool secondaryEnable = false;
    std::string Subject = "The OTP for " + userName;
    std::string Message;
    uint16_t sendMailRetVal = 0;
    const std::regex pattern(
        R"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)");
    auto& otpEntry = userOTPs[userName];
    if (userName.empty())
    {
        log<level::ERR>("User name is empty");
        return false;
    }
    // Check primary mail service
    try
    {
        auto primaryProxy = bus.new_method_call(
            mailService, mailObjpath, "org.freedesktop.DBus.Properties", "Get");
        primaryProxy.append(primaryMailIfc, "Enable");
        auto reply = bus.call(primaryProxy);
        std::variant<bool> value;
        reply.read(value);
        primaryEnable = std::get<bool>(value);
    }
    catch (const sdbusplus::exception::exception& e)
    {
        lg2::error("Failed to get primary mail enable status: {ERR}", "ERR",
                   e.what());
    }

    // Check secondary mail service
    try
    {
        auto secondaryProxy = bus.new_method_call(
            mailService, mailObjpath, "org.freedesktop.DBus.Properties", "Get");
        secondaryProxy.append(secondaryMailIfc, "Enable");
        auto reply = bus.call(secondaryProxy);
        std::variant<bool> value;
        reply.read(value);
        secondaryEnable = std::get<bool>(value);
    }
    catch (const sdbusplus::exception::exception& e)
    {
        lg2::error("Failed to get secondary mail enable status: {ERR}", "ERR",
                   e.what());
    }

    // If neither is enabled, Cannot send OTP to Mail ID, return false
    if (!(primaryEnable || secondaryEnable))
    {
        lg2::error("Cannot send OTP to Mail ID, mail service is not enabled");
        return false;
    }
    const auto& user = usersList[userName];
    std::string mailid = user.get()->smtpMailID();

    if (!std::regex_match(mailid, pattern))
    {
        log<level::ERR>("Invalid Mail ID");
        return false;
    }

    for (int iter = 0; iter < otpFixedLen; iter++)
    {
        generateRandomNumber(&randomNumber, 1);
        otpEntry.OTP[iter] = numbers[(randomNumber % (sizeof(numbers) - 1))];
    }

    Message = "The OTP has been sent for UserName : " + userName + " " +
              std::string(reinterpret_cast<const char*>(otpEntry.OTP),
                          sizeof(otpEntry.OTP));
    otpEntry.timervalue = otpTimeOutInSec;

    try
    {
        auto otpGeneration =
            bus.new_method_call(mailService, mailObjpath, mailIfc, mailMethod);
        otpGeneration.append(mailid, Subject, Message);
        /*mailMethod returns 0 on success*/
        auto mailStatus = bus.call(otpGeneration);
        mailStatus.read(sendMailRetVal);
        if (!sendMailRetVal)
        {
            lg2::info("OTP mail sent, sendMailRetVal={RETVAL}", "RETVAL",
                      sendMailRetVal);
            return true;
        }
        else
        {
            lg2::info(" unable to send OTP mail , sendMailRetVal={RETVAL}",
                      "RETVAL", sendMailRetVal);
            return false;
        }
    }

    catch (const sdbusplus::exception::SdBusError& e)
    {
        lg2::error("D-Bus call failed:,{ERROR}", "ERROR", e.what());
        return false;
    }
}

int pamFunctionConversation(int numMsg, const struct pam_message** msgs,
                            struct pam_response** resp, void* appdataPtr)
{
    if ((appdataPtr == nullptr) || (msgs == nullptr) || (resp == nullptr))
    {
        return PAM_CONV_ERR;
    }

    if (numMsg <= 0 || numMsg >= PAM_MAX_NUM_MSG)
    {
        return PAM_CONV_ERR;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    PasswordData* appPass = reinterpret_cast<PasswordData*>(appdataPtr);
    auto msgCount = static_cast<size_t>(numMsg);
    // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays)
    auto responseArrPtr = std::make_unique<pam_response[]>(msgCount);
    auto responses = std::span(responseArrPtr.get(), msgCount);
    auto messagePtrs = std::span(msgs, msgCount);
    for (size_t i = 0; i < msgCount; ++i)
    {
        const pam_message& msg = *(messagePtrs[i]);

        pam_response& response = responses[i];
        response.resp_retcode = 0;
        response.resp = nullptr;

        int r = appPass->makeResponse(msg, response);
        if (r != PAM_SUCCESS)
        {
            return r;
        }
    }

    *resp = responseArrPtr.release();
    return PAM_SUCCESS;
}

int pamUpdatePassword(const std::string& username, const std::string& password)
{
    PasswordData data;
    if (int ret = data.addPrompt("New password: ", password);
        ret != PAM_SUCCESS)
    {
        return ret;
    }
    if (int ret = data.addPrompt("Retype new password: ", password);
        ret != PAM_SUCCESS)
    {
        return ret;
    }
    const struct pam_conv localConversation = {pamFunctionConversation, &data};
    pam_handle_t* localAuthHandle = nullptr; // this gets set by pam_start

    int retval = pam_start("webserver", username.c_str(), &localConversation,
                           &localAuthHandle);
    if (retval != PAM_SUCCESS)
    {
        return retval;
    }

    retval = pam_chauthtok(localAuthHandle, PAM_SILENT);
    if (retval != PAM_SUCCESS)
    {
        pam_end(localAuthHandle, PAM_SUCCESS);
        return retval;
    }
    return pam_end(localAuthHandle, PAM_SUCCESS);
}
bool UserMgr::otpValidationPasswordUpdate(std::string userName, std::string otp,
                                          std::string newPassword)
{
    if (userName.empty())
    {
        log<level::ERR>("User name is empty");
    }
    if (otp.empty())
    {
        log<level::ERR>("OTP data is empty");
    }
    if (newPassword.empty())
    {
        log<level::ERR>("Password empty");
    }
    auto it = userOTPs.find(userName);
    if (it != userOTPs.end() &&
        compareStringWithBytes(
            otp, reinterpret_cast<const unsigned char*>(it->second.OTP)))
    {
        if (pamUpdatePassword(userName, newPassword) != 0)
        {
            log<level::ERR>("Password update failed");
            return false;
        }
        memset(it->second.OTP, 0, sizeof(it->second.OTP));
        return true;
    }
    return false;
}

std::map<std::string, std::string> UserMgr::readPamConfigFile(
    const std::string& filePath)
{
    std::map<std::string, std::string> config;
    std::ifstream ifs(filePath);
    if (!ifs.is_open())
    {
        lg2::error("Failed to open PAM config file {FILENAME}", "FILENAME",
                   filePath);
        return config;
    }
    std::string line;
    while (std::getline(ifs, line))
    {
        auto comment = line.find('#');
        if (comment != std::string::npos)
        {
            line = line.substr(0, comment);
        }
        auto pos = line.find('=');
        if (pos != std::string::npos)
        {
            config[line.substr(0, pos)] = line.substr(pos + 1);
        }
    }
    return config;
}

int UserMgr::setPamModuleConfValue(const std::string& confFile,
                                   const std::string& argName,
                                   const std::string& argValue)
{
    std::string tmpConfFile = confFile + "_tmp";
    std::ifstream fileToRead(confFile, std::ios::in);
    std::ofstream fileToWrite(tmpConfFile, std::ios::out);
    if (!fileToRead.is_open() || !fileToWrite.is_open())
    {
        lg2::error("Failed to open pam configuration file {FILENAME}",
                   "FILENAME", confFile);
        // Delete the unused tmp file
        if (std::remove(tmpConfFile.c_str()) != 0)
        {
            lg2::error("Failed to remove temporary file {TMPFILE}", "TMPFILE",
                       tmpConfFile);
        }
        return failure;
    }
    std::string line;
    auto argSearch = argName + "=";
    size_t startPos = 0;
    size_t endPos = 0;
    bool found = false;
    while (getline(fileToRead, line))
    {
        // skip comments section starting with #
        if ((startPos = line.find('#')) != std::string::npos)
        {
            if (startPos == 0)
            {
                fileToWrite << line << std::endl;
                continue;
            }
            // skip comments after meaningful section and process those
            line = line.substr(0, startPos);
        }
        if ((startPos = line.find(argSearch)) != std::string::npos)
        {
            if ((endPos = line.find(' ', startPos)) == std::string::npos)
            {
                endPos = line.size();
            }
            startPos += argSearch.size();
            fileToWrite << line.substr(0, startPos) << argValue
                        << line.substr(endPos, line.size() - endPos)
                        << std::endl;
            found = true;
            continue;
        }
        fileToWrite << line << std::endl;
    }
    fileToWrite.close();
    fileToRead.close();
    if (found)
    {
        if (std::rename(tmpConfFile.c_str(), confFile.c_str()) == 0)
        {
            return success;
        }
    }
    // No changes, so delete the unused tmp file
    if (std::remove(tmpConfFile.c_str()) != 0)
    {
        lg2::error("Failed to remove temporary file {TMPFILE}", "TMPFILE",
                   tmpConfFile);
    }
    return failure;
}

void UserMgr::userEnable(const std::string& userName, bool enabled)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    throwForUserDoesNotExist(userName);
    if (isDefaultUser(userName))
    {
        lg2::error("Access denied to delete user '{USER_NAME}'", "USER_NAME",
                   userName);
        elog<NotAllowed>(
            Reason("Delete option is not allowed for default user"));
    }
    try
    {
        executeUserModifyUserEnable(userName.c_str(), enabled);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to modify user enabled state for '{USERNAME}'",
                   "USERNAME", userName);
        elog<InternalFailure>();
    }

    usersList[userName]->setUserEnabled(enabled);
    lg2::info("User '{USERNAME}' has been {STATUS}", "USERNAME", userName,
              "STATUS", enabled ? "Enabled" : "Disabled");
}

/**
 * faillock app will provide the user failed login list with when the attempt
 * was made, the type, the source, and if it's valid.
 *
 * Valid in this case means that the attempt was made within the fail_interval
 * time. So, we can check this list for the number of valid entries (lines
 * ending with 'V') compared to the maximum allowed to determine if the user is
 * locked out.
 *
 * This data is only refreshed when an attempt is made, so if the user appears
 * to be locked out, we must also check if the most recent attempt was older
 * than the unlock_time to know if the user has since been unlocked.
 **/
bool UserMgr::parseFaillockForLockout(
    const std::vector<std::string>& faillockOutput)
{
    uint16_t failAttempts = 0;
    time_t lastFailedAttempt{};
    for (const std::string& line : faillockOutput)
    {
        if (!line.ends_with("V"))
        {
            continue;
        }

        // Count this failed attempt
        failAttempts++;

        // Update the last attempt time
        // First get the "when" which is the first two words (date and time)
        size_t pos = line.find(" ");
        if (pos == std::string::npos)
        {
            continue;
        }
        pos = line.find(" ", pos + 1);
        if (pos == std::string::npos)
        {
            continue;
        }
        std::string failDateTime = line.substr(0, pos);

        // NOTE: Cannot use std::get_time() here as the implementation of %y in
        // libstdc++ does not match POSIX strptime() before gcc 12.1.0
        // https://gcc.gnu.org/git/?p=gcc.git;a=commit;h=a8d3c98746098e2784be7144c1ccc9fcc34a0888
        std::tm tmStruct = {};
        if (!strptime(failDateTime.c_str(), "%F %T", &tmStruct))
        {
            lg2::error("Failed to parse latest failure date/time");
            elog<InternalFailure>();
        }

        time_t failTimestamp = std::mktime(&tmStruct);
        lastFailedAttempt = std::max(failTimestamp, lastFailedAttempt);
    }

    // check if failed attempts have reached max login attempts yet
    if (failAttempts < AccountPolicyIface::maxLoginAttemptBeforeLockout())
    {
        return false;
    }
    // check if NOT in Manual mode && time has expired
    if ((AccountPolicyIface::accountUnlockTimeout() != 0) &&
        (lastFailedAttempt +
             static_cast<time_t>(AccountPolicyIface::accountUnlockTimeout()) <=
         std::time(NULL)))
    {
        return false;
    }

    return true;
}

bool UserMgr::userLockedForFailedAttempt(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    if (AccountPolicyIface::maxLoginAttemptBeforeLockout() == 0)
    {
        return false;
    }

    std::vector<std::string> output;
    try
    {
        output = getFailedAttempt(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to read login failure counter");
        elog<InternalFailure>();
    }

    return parseFaillockForLockout(output);
}

bool UserMgr::userLockedForFailedAttempt(const std::string& userName,
                                         const bool& value)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    if (value == true)
    {
        return userLockedForFailedAttempt(userName);
    }

    try
    {
        // Clear user fail records
        executeUserClearFailRecords(userName.c_str());
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to reset login failure counter");
        elog<InternalFailure>();
    }

    return userLockedForFailedAttempt(userName);
}

bool UserMgr::userPasswordExpired(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};

    struct spwd spwd{};
    struct spwd* spwdPtr = nullptr;
    auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }
    std::vector<char> buffer(buflen);
    auto status =
        getspnam_r(userName.c_str(), &spwd, buffer.data(), buflen, &spwdPtr);
    // On success, getspnam_r() returns zero, and sets *spwdPtr to spwd.
    // If no matching password record was found, these functions return 0
    // and store NULL in *spwdPtr
    if ((status == 0) && (&spwd == spwdPtr))
    {
        // Determine password validity per "chage" docs, where:
        //   spwd.sp_lstchg == 0 means password is expired, and
        //   spwd.sp_max == -1 means the password does not expire.
        long today = static_cast<long>(time(NULL)) / secondsPerDay;
        if ((spwd.sp_lstchg == 0) ||
            ((spwd.sp_max != -1) && ((spwd.sp_max + spwd.sp_lstchg) < today)))
        {
            return true;
        }
    }
    else
    {
        // User entry is missing in /etc/shadow, indicating no SHA password.
        // Treat this as new user without password entry in /etc/shadow
        // TODO: Add property to indicate user password was not set yet
        // https://github.com/openbmc/phosphor-user-manager/issues/8
        return false;
    }

    return false;
}

UserSSHLists UserMgr::getUserAndSshGrpList()
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};

    std::vector<std::string> userList;
    std::vector<std::string> sshUsersList;
    struct passwd pw, *pwp = nullptr;
    std::array<char, 1024> buffer{};

    phosphor::user::File passwd(passwdFileName, "r");
    if ((passwd)() == NULL)
    {
        lg2::error("Error opening {FILENAME}", "FILENAME", passwdFileName);
        elog<InternalFailure>();
    }

    while (true)
    {
        auto r = fgetpwent_r((passwd)(), &pw, buffer.data(), buffer.max_size(),
                             &pwp);
        if ((r != 0) || (pwp == NULL))
        {
            // Any error, break the loop.
            break;
        }
#ifdef ENABLE_ROOT_USER_MGMT
        // Add all users whose UID >= 1000 and < 65534
        // and special UID 0.
        if ((pwp->pw_uid == 0) ||
            ((pwp->pw_uid >= 1000) && (pwp->pw_uid < 65534)))
#else
        // Add all users whose UID >=1000 and < 65534
        if ((pwp->pw_uid >= 1000) && (pwp->pw_uid < 65534))
#endif
        {
            std::string userName(pwp->pw_name);
            userList.emplace_back(userName);

            // ssh doesn't have separate group. Check login shell entry to
            // get all users list which are member of ssh group.
            std::string loginShell(pwp->pw_shell);
            if (loginShell == "/bin/sh")
            {
                sshUsersList.emplace_back(userName);
            }
        }
    }
    endpwent();
    return std::make_pair(std::move(userList), std::move(sshUsersList));
}

size_t UserMgr::getIpmiUsersCount()
{
    std::vector<std::string> userList = getUsersInGroup("ipmi");
    return userList.size();
}

size_t UserMgr::getNonIpmiUsersCount()
{
    std::vector<std::string> ipmiUsers = getUsersInGroup("ipmi");
    return usersList.size() - ipmiUsers.size();
}

std::vector<std::string> UserMgr::allGroups() const
{
    std::vector<std::string> userGroups;
    /*The "redfish-hostiface" group can only be used by BIOS/HOST
     * with Get BootStrap Credentials IPMI command to create a HI user.
     * And it must not be used for creating local user either with
     * IPMITOOL set user command or Redfish AccountService schema.
     * Therefore, block the "redfish-hostiface" group from
     * "AllGroups" DBus property.
     */
    for (const auto& group : groupsMgr)
    {
        if (group.compare("redfish-hostiface"))
        {
            userGroups.push_back(group);
        }
    }
    return userGroups;
}

bool UserMgr::isUserEnabled(const std::string& userName)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    std::array<char, 4096> buffer{};
    struct spwd spwd;
    struct spwd* resultPtr = nullptr;
    int status = getspnam_r(userName.c_str(), &spwd, buffer.data(),
                            buffer.max_size(), &resultPtr);
    if (!status && (&spwd == resultPtr))
    {
        // according to chage/usermod code -1 means that account does not expire
        // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c
        if (resultPtr->sp_expire < 0)
        {
            return true;
        }

        // check account expiration date against current date
        if (resultPtr->sp_expire > currentDate())
        {
            return true;
        }

        return false;
    }
    return false; // assume user is disabled for any error.
}

std::vector<std::string> UserMgr::getUsersInGroup(const std::string& groupName)
{
    std::vector<std::string> usersInGroup;
    std::vector<std::string> output;
    try
    {
        output = phosphor::user::executeCmd("/usr/sbin/groupmems", "-l", "-g",
                                            groupName.c_str());
    }
    catch (const phosphor::user::InternalFailure& e)
    {
        lg2::error("Group '{GROUPNAME}' not found", "GROUPNAME", groupName);
        // Don't throw error, just return empty userList - fallback
        return usersInGroup;
    }
    if (!output.empty())
    {
        boost::algorithm::trim_right(output[0]);
        boost::algorithm::split(usersInGroup, output[0],
                                boost::algorithm::is_any_of("\t "),
                                boost::token_compress_on);
    }
    return usersInGroup;
}

DbusUserObj UserMgr::getPrivilegeMapperObject(void)
{
    DbusUserObj objects;
    try
    {
        std::string basePath = "/xyz/openbmc_project/user/ldap/openldap";
        std::string interface = "xyz.openbmc_project.User.Ldap.Config";

        auto ldapMgmtService =
            getServiceName(std::move(basePath), std::move(interface));
        auto method = bus.new_method_call(
            ldapMgmtService.c_str(), ldapMgrObjBasePath,
            "org.freedesktop.DBus.ObjectManager", "GetManagedObjects");

        auto reply = bus.call(method);
        reply.read(objects);
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Unable to get the User Service: {ERR}", "ERR", e);
        throw;
    }
    catch (const sdbusplus::exception_t& e)
    {
        lg2::error("Failed to execute GetManagedObjects at {PATH}: {ERR}",
                   "PATH", ldapMgrObjBasePath, "ERR", e);
        throw;
    }
    return objects;
}

std::string UserMgr::getServiceName(std::string&& path, std::string&& intf)
{
    auto mapperCall = bus.new_method_call(objMapperService, objMapperPath,
                                          objMapperInterface, "GetObject");

    mapperCall.append(std::move(path));
    mapperCall.append(std::vector<std::string>({std::move(intf)}));

    std::map<std::string, std::vector<std::string>> mapperResponse;
    try
    {
        auto mapperResponseMsg = bus.call(mapperCall);
        mapperResponseMsg.read(mapperResponse);
    }
    catch (const sdbusplus::exception_t& e)
    {
        lg2::error("Error in mapper call: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
    }

    if (mapperResponse.begin() == mapperResponse.end())
    {
        lg2::error("Invalid response from mapper");
        elog<InternalFailure>();
    }

    return mapperResponse.begin()->first;
}

gid_t UserMgr::getPrimaryGroup(const std::string& userName) const
{
    static auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }

    struct passwd pwd;
    struct passwd* pwdPtr = nullptr;
    std::vector<char> buffer(buflen);

    auto status = getpwnam_r(userName.c_str(), &pwd, buffer.data(),
                             buffer.size(), &pwdPtr);
    // On success, getpwnam_r() returns zero, and set *pwdPtr to pwd.
    // If no matching password record was found, these functions return 0
    // and store NULL in *pwdPtr
    if (!status && (&pwd == pwdPtr))
    {
        return pwd.pw_gid;
    }

    lg2::error("User {USERNAME} does not exist", "USERNAME", userName);
    elog<UserNameDoesNotExist>();
}

gid_t UserMgr::getRadiusUserID(const std::string& userName, int* pw_uid) const
{
    static auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }

    struct passwd pwd;
    struct passwd* pwdPtr = nullptr;
    std::vector<char> buffer(buflen);

    auto status = getpwnam_r(userName.c_str(), &pwd, buffer.data(),
                             buffer.size(), &pwdPtr);
    // On success, getpwnam_r() returns zero, and set *pwdPtr to pwd.
    // If no matching password record was found, these functions return 0
    // and store NULL in *pwdPtr
    if (!status && (&pwd == pwdPtr))
    {
        *pw_uid = pwdPtr->pw_uid;
        return pwd.pw_gid;
    }

    lg2::error("User {USERNAME} does not exist", "USERNAME", userName);
    elog<UserNameDoesNotExist>();
}

bool UserMgr::isGroupMember(const std::string& userName, gid_t primaryGid,
                            const std::string& groupName) const
{
    static auto buflen = sysconf(_SC_GETGR_R_SIZE_MAX);
    if (buflen <= 0)
    {
        // Use a default size if there is no hard limit suggested by sysconf()
        buflen = 1024;
    }

    struct group grp;
    struct group* grpPtr = nullptr;
    std::vector<char> buffer(buflen);

    auto status = getgrnam_r(groupName.c_str(), &grp, buffer.data(),
                             buffer.size(), &grpPtr);

    // Groups with a lot of members may require a buffer of bigger size than
    // suggested by _SC_GETGR_R_SIZE_MAX.
    // 32K should be enough for about 2K members.
    constexpr auto maxBufferLength = 32 * 1024;
    while (status == ERANGE && buflen < maxBufferLength)
    {
        buflen *= 2;
        buffer.resize(buflen);

        lg2::debug("Increase buffer for getgrnam_r() to {SIZE}", "SIZE",
                   buflen);

        status = getgrnam_r(groupName.c_str(), &grp, buffer.data(),
                            buffer.size(), &grpPtr);
    }

    // On success, getgrnam_r() returns zero, and set *grpPtr to grp.
    // If no matching group record was found, these functions return 0
    // and store NULL in *grpPtr
    if (!status && (&grp == grpPtr))
    {
        if (primaryGid == grp.gr_gid)
        {
            return true;
        }

        for (auto i = 0; grp.gr_mem && grp.gr_mem[i]; ++i)
        {
            if (userName == grp.gr_mem[i])
            {
                return true;
            }
        }
    }
    else if (status == ERANGE)
    {
        lg2::error("Group info of {GROUP} requires too much memory", "GROUP",
                   groupName);
    }
    else
    {
        lg2::error("Group {GROUP} does not exist", "GROUP", groupName);
    }

    return false;
}

void UserMgr::executeGroupCreation(const char* groupName)
{
    executeCmd("/usr/sbin/groupadd", groupName);
}

void UserMgr::executeGroupDeletion(const char* groupName)
{
    executeCmd("/usr/sbin/groupdel", groupName);
}

/**
 * @brief Helper to read and parse JSON file.
 *
 * @return Parsed JSON object or nullopt on failure.
 */
std::optional<nlohmann::json> readJsonFile(const std::string& path)
{
    std::ifstream jsonFile(path);
    if (!jsonFile.good())
    {
        lg2::error("JSON file not found: {PATH}", "PATH", path);
        return std::nullopt;
    }

    try
    {
        return nlohmann::json::parse(jsonFile, nullptr, false);
    }
    catch (const nlohmann::json::parse_error& e)
    {
        lg2::error("Failed to parse JSON file: {PATH} - {ERROR}", "PATH", path,
                   "ERROR", e.what());
        return std::nullopt;
    }
}

uint8_t UserMgr::getChannelFromIP(const std::string& targetIp)
{
    std::map<uint8_t, std::string> channelMap = getChannelInterfaceMap();
    std::map<std::string, InterfaceInfo> interfaceMap;

    struct ifaddrs* ifaddr;
    if (getifaddrs(&ifaddr) == -1)
    {
        lg2::error(
            "Failed to retrieve interface list using getifaddrs: {ERROR}",
            "ERROR", strerror(errno));
        return std::numeric_limits<uint8_t>::max();
    }

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next)
    {
        if (!ifa->ifa_addr)
            continue;

        std::string ifaceName(ifa->ifa_name);
        /* Extract base interface name (strip VLAN suffix) e.g., eth1.1 -> eth1
         */
        std::string baseIface = ifaceName;
        size_t dotPos = baseIface.find('.');
        if (dotPos != std::string::npos)
        {
            baseIface = baseIface.substr(0, dotPos);
        }

        bool found = false;
        uint8_t loopValue = 0;
        for (const auto& [channelId, name] : channelMap)
        {
            (void)channelId;
            if (name == baseIface)
            {
                found = true;
                break;
            }
            ++loopValue;
        }

        if (!found)
            continue;

        char ipStr[INET6_ADDRSTRLEN] = {};
        void* addr = nullptr;

        if (ifa->ifa_addr->sa_family == AF_INET)
        {
            addr = &((struct sockaddr_in*)ifa->ifa_addr)->sin_addr;
            inet_ntop(AF_INET, addr, ipStr, sizeof(ipStr));
            if (targetIp == ipStr)
            {
                freeifaddrs(ifaddr);
                return loopValue;
            }
        }
        else if (ifa->ifa_addr->sa_family == AF_INET6)
        {
            addr = &((struct sockaddr_in6*)ifa->ifa_addr)->sin6_addr;
            inet_ntop(AF_INET6, addr, ipStr, sizeof(ipStr));
            if (targetIp == ipStr)
            {
                freeifaddrs(ifaddr);
                return loopValue;
            }
        }
    }

    freeifaddrs(ifaddr);
    return std::numeric_limits<uint8_t>::max();
}

UserInfoMap UserMgr::getUserInfo(std::string userName, std::string ipAddress)
{
    struct privilageStruct privBuf[4] = {{1, "priv-admin"},
                                         {2, "priv-operator"},
                                         {3, "priv-user"},
                                         {4, "priv-noaccess"}};
    UserInfoMap userInfo;
    int userID = 0, retval = 0;
    std::vector<uint8_t> userChannelAccess;
    uint8_t channelNo = getChannelFromIP(ipAddress);
    std::vector<uint8_t> currentPamOrder;
    currentPamOrder = getPamOrder();
    for (uint8_t value : currentPamOrder)
    {
        if (value == 1)
        {
            if (isUserExist(userName) &&
                channelNo != std::numeric_limits<uint8_t>::max())
            {
                const auto& user = usersList[userName];
                userChannelAccess.resize(
                    std::max(userChannelAccess.size(),
                             static_cast<size_t>(channelNo + 1)));
                userChannelAccess = user.get()->userChannelAccess();
                if (userChannelAccess[channelNo])
                {
                    std::vector<std::string> priv = user.get()->userPrivilege();
                    priv.resize(std::max(priv.size(),
                                         static_cast<size_t>(channelNo + 1)));
                    userInfo.emplace("UserPrivilege", priv[channelNo]);
                    userInfo.emplace("UserGroups", user.get()->userGroups());
                    userInfo.emplace("UserEnabled", user.get()->userEnabled());
                    userInfo.emplace("UserLockedForFailedAttempt",
                                     user.get()->userLockedForFailedAttempt());
                    userInfo.emplace("UserPasswordExpired",
                                     user.get()->userPasswordExpired());
                    userInfo.emplace("RemoteUser", false);
                    userInfo.emplace("UserType", std::string("internal"));
                    return userInfo;
                }
            }
            else
                continue;
        }
        if (value == 2)
        {
            auto primaryGid = getPrimaryGroup(userName);
            int Gid = int(primaryGid);
            DbusUserObj objects = getPrivilegeMapperObject();
            std::string ldapConfigPath;
            std::string userPrivilege;

            try
            {
                for (const auto& [path, interfaces] : objects)
                {
                    auto it =
                        interfaces.find("xyz.openbmc_project.Object.Enable");
                    if (it != interfaces.end())
                    {
                        auto propIt = it->second.find("Enabled");
                        if (propIt != it->second.end() &&
                            std::get<bool>(propIt->second))
                        {
                            ldapConfigPath = path.str + '/';
                            break;
                        }
                    }
                }
                if (ldapConfigPath.empty())
                {
                    continue;
                }

                std::string userType;
                if (ldapConfigPath.find("active_directory") !=
                    std::string::npos)
                {
                    userType = "ad";
                }
                else if (ldapConfigPath.find("openldap") != std::string::npos)
                {
                    userType = "ldap";
                }
                for (const auto& [path, interfaces] : objects)
                {
                    if (!path.str.starts_with(ldapConfigPath))
                    {
                        continue;
                    }

                    auto it = interfaces.find(
                        "xyz.openbmc_project.User.PrivilegeMapperEntry");
                    if (it != interfaces.end())
                    {
                        std::string privilege;
                        std::string groupName;

                        for (const auto& [propName, propValue] : it->second)
                        {
                            if (propName == "GroupName")
                            {
                                groupName = std::get<std::string>(propValue);
                            }
                            else if (propName == "Privilege")
                            {
                                privilege = std::get<std::string>(propValue);
                            }
                        }

                        if (!groupName.empty() && !privilege.empty() &&
                            isGroupMember(userName, primaryGid, groupName))
                        {
                            userPrivilege = privilege;
                            break;
                        }
                    }
                    if (!userPrivilege.empty())
                    {
                        break;
                    }
                }

                if (!userPrivilege.empty())
                {
                    userInfo.emplace("UserPrivilege", userPrivilege);
                    userInfo.emplace("RemoteUser", true);
                    userInfo.emplace("UserType", userType);
                    break;
                }
                else
                {
                    if (Gid > 100)
                    {
                        lg2::warning(
                            "LDAP group privilege mapping does not exist, "
                            "default \"priv-user\" is used");
                        userInfo.emplace("UserPrivilege", "priv-user");
                        userInfo.emplace("RemoteUser", true);
                        userInfo.emplace("UserType", userType);
                    }
                    else
                        continue;
                }
            }
            catch (const std::bad_variant_access& e)
            {
                lg2::error("Error while accessing variant: {ERR}", "ERR", e);
                elog<InternalFailure>();
            }
        }
        if (value == 3)
        {
            auto primaryGid = getPrimaryGroup(userName);
            int primaryPriv = (int)primaryGid;
            bool radiusEnableStatus = false;
            std::unique_ptr<void, int (*)(void*)> bnss_radius_handle(
                dlopen("/usr/lib/libnss_radius.so", RTLD_LAZY), dlclose);
            if (bnss_radius_handle)
            {
                int (*getRadiusEnableDbusProperty)(bool*) =
                    reinterpret_cast<int (*)(bool*)>(
                        dlsym(bnss_radius_handle.get(),
                              "getRadiusEnableDbusProperty"));
                if (NULL != getRadiusEnableDbusProperty)
                {
                    retval = getRadiusEnableDbusProperty(&radiusEnableStatus);
                    if (!((retval < 0) || (radiusEnableStatus == false)))
                    {
                        getRadiusUserInfoType getRadiusUserInfo =
                            reinterpret_cast<getRadiusUserInfoType>(
                                dlsym(bnss_radius_handle.get(),
                                      "_nss_radius_getpwnam_r"));
                        if (getRadiusUserInfo)
                        {
                            struct passwd pwd;
                            char nameBuf[MAX_USER_NAME_LEN] = {0};
                            pwd.pw_name = nameBuf;
                            char buf[MAX_USER_NAME_LEN];
                            int err = 0;
                            getRadiusUserInfo(
                                const_cast<char*>(userName.c_str()), &pwd, buf,
                                sizeof(buf), &err);
                            userID = pwd.pw_uid;
                            primaryPriv = pwd.pw_gid;
                            if (userID >= 9000)
                            {
                                int iter = 0;
                                for (iter = 0;
                                     iter < ((signed)(sizeof(privBuf) /
                                                      sizeof(privBuf[0])));
                                     iter++)
                                {
                                    if (primaryPriv == privBuf[iter].privNum)
                                    {
                                        userInfo.emplace("UserPrivilege",
                                                         privBuf[iter].privStr);
                                        userInfo.emplace("RemoteUser", true);
                                        userInfo.emplace("UserType",
                                                         std::string("radius"));
                                        return userInfo;
                                    }
                                    else
                                        continue;
                                }
                            }
                            else
                                continue;
                        }
                    }
                    else
                        continue;
                }
                else
                    continue;
            }
            else
                continue;
        }
    }
    return userInfo;
}

void UserMgr::initializeAccountPolicy()
{
    unsigned long tmp = 0;
    auto pwQuality = readPamConfigFile(pwQualityConfigFile);
    auto pwHistory = readPamConfigFile(pwHistoryConfigFile);
    auto faillock = readPamConfigFile(faillockConfigFile);
    /*minPasswordLength*/
    auto it = pwQuality.find(minPasswdLenProp);
    if (it == pwQuality.end())
    {
        AccountPolicyIface::minPasswordLength(minPasswdLength);
    }
    else
    {
        try
        {
            tmp = std::stoul(it->second);
            auto value = minPasswdLength;
            if (tmp > std::numeric_limits<decltype(value)>::max())
            {
                throw std::out_of_range("Out of range");
            }
            AccountPolicyIface::minPasswordLength(
                static_cast<decltype(value)>(tmp));
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for MinPasswordLength: {ERR}", "ERR", e);
            throw;
        }
    }
    /*rememberOldPasswordTimes*/
    it = pwHistory.find(remOldPasswdCount);
    if (it == pwHistory.end())
        AccountPolicyIface::rememberOldPasswordTimes(0);
    else
    {
        try
        {
            tmp = std::stoul(it->second);
            auto value = minPasswdLength;
            if (tmp > std::numeric_limits<decltype(value)>::max())
            {
                throw std::out_of_range("Out of range");
            }
            AccountPolicyIface::rememberOldPasswordTimes(
                static_cast<decltype(value)>(tmp));
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for RememberOldPasswordTimes: {ERR}", "ERR",
                       e);
            throw;
        }
    }
    /*passwordPolicyComplexity (minClass + maxClassRepeat from same pwQuality
     * map)*/
    it = pwQuality.find(minClass);
    if (it != pwQuality.end())
    {
        try
        {
            tmp = std::stoul(it->second);
            if (tmp < 3)
            {
                AccountPolicyIface::passwordPolicyComplexity("Disabled");
            }
            else if (tmp == 3)
            {
                AccountPolicyIface::passwordPolicyComplexity("Low");
            }
            else
            {
                auto it2 = pwQuality.find(maxClassRepeat);
                if (it2 != pwQuality.end())
                    AccountPolicyIface::passwordPolicyComplexity(
                        std::stoul(it2->second) == 0 ? "Medium" : "High");
            }
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for PasswordPolicy: {ERR}", "ERR", e);
            throw;
        }
    }
    /*maxLoginAttemptBeforeLockout*/
    it = faillock.find(maxFailedAttempt);
    if (it == faillock.end())
    {
        AccountPolicyIface::maxLoginAttemptBeforeLockout(0);
    }
    else
    {
        try
        {
            tmp = std::stoul(it->second);
            if (tmp > std::numeric_limits<uint16_t>::max())
            {
                throw std::out_of_range("Out of range");
            }
            AccountPolicyIface::maxLoginAttemptBeforeLockout(
                static_cast<uint16_t>(tmp));
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for MaxLoginAttemptBeforLockout: {ERR}",
                       "ERR", e);
            throw;
        }
    }
    /*accountUnlockTimeout*/
    it = faillock.find(unlockTimeout);
    if (it == faillock.end())
    {
        AccountPolicyIface::accountUnlockTimeout(0);
    }
    else
    {
        try
        {
            tmp = std::stoul(it->second);
            if (tmp > std::numeric_limits<uint32_t>::max())
            {
                throw std::out_of_range("Out of range");
            }
            AccountPolicyIface::accountUnlockTimeout(
                static_cast<uint32_t>(tmp));
        }
        catch (const std::exception& e)
        {
            lg2::error("Exception for AccountUnlockTimeout: {ERR}", "ERR", e);
            throw;
        }
    }
}
void UserMgr::initUserObjects(void)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    std::vector<std::string> userNameList;
    std::vector<std::string> sshGrpUsersList;
    UserSSHLists userSSHLists = getUserAndSshGrpList();
    userNameList = std::move(userSSHLists.first);
    sshGrpUsersList = std::move(userSSHLists.second);
    auto userJsonOpt = readJsonFile(ipmiUserDataBackupFile);
    bool defaultUser = true;
    std::vector<uint8_t> availableChannels = cachedAvailableChannels;

    if (!userNameList.empty())
    {
        std::map<std::string, std::vector<std::string>> groupLists;
        // We only track users that are in the |predefinedGroups|
        // The other groups don't contain real BMC users.
        for (const char* grp : predefinedGroups)
        {
            if (std::strcmp(grp, grpSsh) == 0)
            {
                groupLists.emplace(grp, sshGrpUsersList);
            }
            else
            {
                std::vector<std::string> grpUsersList = getUsersInGroup(grp);
                groupLists.emplace(grp, grpUsersList);
            }
        }
        for (auto& grp : privMgr)
        {
            // priv-noaccess is a pseudo-privilege, not a backing Linux group
            if (grp == "priv-noaccess")
            {
                continue;
            }
            std::vector<std::string> grpUsersList = getUsersInGroup(grp);
            groupLists.emplace(grp, grpUsersList);
        }

        for (auto& user : userNameList)
        {
            std::vector<std::string> userGroups;
            std::vector<std::string> userPriv;
            std::vector<uint8_t> userChannelAccess;
            bool snmpAccessEnableStatus = false;
            std::string mailId;
            if (!userJsonOpt)
            {
                lg2::warning(
                    "User JSON backup file missing or invalid, SNMP access state will default to false");
                if (std::filesystem::exists(ipmiUserDataFile))
                {
                    try
                    {
                        std::filesystem::copy_file(
                            ipmiUserDataFile, ipmiUserDataBackupFile,
                            std::filesystem::copy_options::overwrite_existing);

                        /* File copied successfully from ipmi_user.json
                         * to backup file. Retry reading backup file
                         * to complete initialization */

                        // Retry reading the backup file after copy
                        userJsonOpt = readJsonFile(ipmiUserDataBackupFile);
                    }
                    catch (const std::filesystem::filesystem_error& e)
                    {
                        lg2::error("Failed to copy {SRC} to {DST}: {ERROR}",
                                   "SRC", ipmiUserDataFile, "DST",
                                   ipmiUserDataBackupFile, "ERROR", e.what());
                    }
                }
                else
                {
                    lg2::error("Source file also not found: {PATH}", "PATH",
                               ipmiUserDataFile);
                }
            }
            nlohmann::json userJson =
                userJsonOpt.value_or(nlohmann::json::array());
            for (const auto& entry : userJson)
            {
                if (!entry.contains("user_name") || entry["user_name"] != user)
                    continue;
                if (entry.contains("snmp_access") &&
                    entry["snmp_access"].is_boolean())
                {
                    snmpAccessEnableStatus = entry["snmp_access"].get<bool>();
                    lg2::info(
                        "Restoring SNMP access for user: {USER} = {STATE}",
                        "USER", user, "STATE", snmpAccessEnableStatus);
                }
                if (entry.contains("fixed_smtp_mail_id") &&
                    entry["fixed_smtp_mail_id"].is_string())
                {
                    mailId = entry["fixed_smtp_mail_id"].get<std::string>();
                    lg2::info(
                        "Restoring fixed SMTP Mail ID for user: {USER} = {MAILID}",
                        "USER", user, "MAILID", mailId);
                }
                if (entry.contains("ipmi_enabled") &&
                    entry["ipmi_enabled"].is_array())
                {
                    const auto& ipmiEnabled = entry["ipmi_enabled"];
                    for (auto ch : availableChannels)
                    {
                        if (ch < ipmiEnabled.size() &&
                            ipmiEnabled[ch].is_boolean())
                        {
                            userChannelAccess.push_back(
                                ipmiEnabled[ch].get<bool>() ? 1 : 0);
                        }
                    }
                }

                if (entry.contains("privilege") &&
                    entry["privilege"].is_array())
                {
                    const auto& privArr = entry["privilege"];
                    for (auto ch : availableChannels)
                    {
                        if (ch < privArr.size() && privArr[ch].is_string())
                        {
                            userPriv.emplace_back(
                                privArr[ch].get<std::string>());
                        }
                    }
                }
            }

            for (const auto& grp : groupLists)
            {
                std::vector<std::string> tempGrp = grp.second;
                if (std::find(tempGrp.begin(), tempGrp.end(), user) !=
                    tempGrp.end())
                {
                    if (std::find(privMgr.begin(), privMgr.end(), grp.first) !=
                        privMgr.end())
                    {
                        if (std::find(userPriv.begin(), userPriv.end(),
                                      grp.first) == userPriv.end())
                        {
                            if (defaultUser)
                            {
                                userChannelAccess.assign(
                                    availableChannels.size(), 1);
                                userPriv.assign(availableChannels.size(),
                                                grp.first);
                                defaultUser = false;
                            }
                        }
                    }
                    else
                    {
                        userGroups.emplace_back(grp.first);
                    }
                }
            }
            // Add user objects to the Users path.
            if (userPriv.empty())
            {
                // skip asd user
                continue;
            }
            sdbusplus::message::object_path tempObjPath(usersObjPath);
            tempObjPath /= user;
            std::string objPath(tempObjPath);
            std::sort(userGroups.begin(), userGroups.end());

            usersList.emplace(user,
                              std::make_unique<phosphor::user::Users>(
                                  bus, objPath.c_str(), userGroups, userPriv,
                                  userChannelAccess, isUserEnabled(user),
                                  getPasswordExpiration(user), *this));
            auto& userObj = usersList.at(user);
            userObj->snmpAccessEnableStatus(snmpAccessEnableStatus);
            if (!mailId.empty())
            {
                userObj->smtpMailID(mailId);
            }
        }
    }
}

void UserMgr::load()
{
    std::optional<std::string> authTypeStr;
    if (std::filesystem::exists(mfaConfPath) && serializer.load())
    {
        serializer.deserialize("authtype", authTypeStr);
    }
    auto authType =
        authTypeStr.transform(MultiFactorAuthConfiguration::convertStringToType)
            .value_or(std::optional(MultiFactorAuthType::None));
    if (authType)
    {
        enabled(*authType, true);
    }
}
/**
 * @brief Constructs UserMgr object using an asynchronous D-Bus connection.
 *
 * @param[in] asyncBus - Pointer to the sdbusplus Boost.Asio connection.
 * @param[in] syncBus  - Reference to the synchronous sdbusplus bus handler.
 * @param[in] path     - The D-Bus object path for this manager.
 */
UserMgr::UserMgr(sdbusplus::asio::connection* asyncBus,
                 sdbusplus::bus::bus& syncBus, const std::string& path) :
    /* Initialize the base class (Ifaces) with the asynchronous bus connection
     */
    Ifaces(*asyncBus, path.c_str(), Ifaces::action::defer_emit),
    /*Initialize, 'systemBus' member with the provided asynchronous bus pointer,
       'bus' member with the reference to the synchronous bus, 'path' member
       with the provided D-Bus object path */
    systemBus(asyncBus), bus(syncBus), path(path), serializer(mfaConfPath),
    faillockConfigFile(defaultFaillockConfigFile),
    pwHistoryConfigFile(defaultPWHistoryConfigFile),
    pwQualityConfigFile(defaultPWQualityConfigFile)

{
    UserMgrIface::allPrivileges(privMgr);
    groupsMgr = readAllGroupsOnSystem();
    std::sort(groupsMgr.begin(), groupsMgr.end());
    UserMgrIface::allGroups(groupsMgr);
    for (const auto& [id, name] : getChannelInterfaceMap())
    {
        cachedAvailableChannels.push_back(id);
    }
    initializeAccountPolicy();
    load();
    initUserObjects();
    // emit the signal
    this->emit_object_added();
}

void UserMgr::executeUserAdd(const char* userName, const char* groups,
                             bool sshRequested, bool enabled)
{
    // set EXPIRE_DATE to 0 to disable user, PAM takes 0 as expire on
    // 1970-01-01, that's an implementation-defined behavior
    executeCmd("/usr/sbin/useradd", userName, "-G", groups, "-m", "-N", "-s",
               (sshRequested ? "/bin/sh" : "/sbin/nologin"), "-e",
               (enabled ? "" : "1970-01-01"));
}

void UserMgr::executeUserDelete(const char* userName)
{
    executeCmd("/usr/sbin/userdel", userName, "-rf");
}

void UserMgr::executeUserClearFailRecords(const char* userName)
{
    executeCmd("/usr/sbin/faillock", "--user", userName, "--reset");
}

void UserMgr::executeUserRename(const char* userName, const char* newUserName)
{
    std::string newHomeDir = "/home/";
    newHomeDir += newUserName;
    executeCmd("/usr/sbin/usermod", "-l", newUserName, userName, "-d",
               newHomeDir.c_str(), "-m");
}

void UserMgr::executeUserModify(const char* userName, const char* newGroups,
                                bool sshRequested)
{
    executeCmd("/usr/sbin/usermod", userName, "-G", newGroups, "-s",
               (sshRequested ? "/bin/sh" : "/sbin/nologin"));
}

void UserMgr::executeUserModifyUserEnable(const char* userName, bool enabled)
{
    // set EXPIRE_DATE to 0 to disable user, PAM takes 0 as expire on
    // 1970-01-01, that's an implementation-defined behavior
    executeCmd("/usr/sbin/usermod", userName, "-e",
               (enabled ? "" : "1970-01-01"));
}

std::vector<std::string> UserMgr::getFailedAttempt(const char* userName)
{
    return executeCmd("/usr/sbin/faillock", "--user", userName);
}

MultiFactorAuthType UserMgr::enabled(MultiFactorAuthType value, bool skipSignal)
{
    if (value == enabled())
    {
        return value;
    }
    switch (value)
    {
        case MultiFactorAuthType::None:
            for (auto type : {MultiFactorAuthType::GoogleAuthenticator})
            {
                for (auto& u : usersList)
                {
                    u.second->enableMultiFactorAuth(type, false);
                }
            }
            break;
        default:
            for (auto& u : usersList)
            {
                u.second->enableMultiFactorAuth(value, true);
            }
            break;
    }
    serializer.serialize(
        "authtype", MultiFactorAuthConfiguration::convertTypeToString(value));
    serializer.store();
    return MultiFactorAuthConfigurationIface::enabled(value, skipSignal);
}

bool UserMgr::secretKeyRequired(std::string userName)
{
    if (usersList.contains(userName))
    {
        return usersList[userName]->secretKeyGenerationRequired();
    }
    return false;
}

void UserMgr::executeUserPasswordExpiration(const char* userName,
                                            const long int passwordLastChange,
                                            const long int passwordAge) const
{
    executeCmd("/usr/bin/chage", userName, "--lastday",
               std::to_string(passwordLastChange).c_str(), "--maxdays",
               std::to_string(passwordAge).c_str());
}

void UserMgr::getShadowData(const std::string& userName,
                            struct spwd& spwd) const
{
    struct spwd* p = nullptr;

    auto buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0)
        buflen = 1024;

    std::vector<char> buffer(buflen);
    auto status =
        getspnam_r(userName.c_str(), &spwd, buffer.data(), buflen, &p);
    if (status)
    {
        lg2::warning("Failed to get shadow entry for the user {USER_NAME}",
                     "USER_NAME", userName.c_str());
        elog<InternalFailure>();
    }

    spwd.sp_namp = nullptr;
    spwd.sp_pwdp = nullptr;
}

uint64_t UserMgr::getPasswordExpiration(const std::string& userName) const
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    struct spwd spwd{};
    getShadowData(userName, spwd);

    // use default value for maximum password age to check that password
    // expiration was not specified
    // TODO: this default value might be changed, so it should be obtain
    // properly instead of hardcoding
    if (spwd.sp_max == 99999)
    {
        return getDefaultPasswordExpiration();
    }

    // process last change date and maximum password age according to
    // list_fields() in
    // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c#L266

    // if last change is negative, then password does not exprire
    // if last change is positive and maximum password age is negative, then
    // password does not expire
    if (spwd.sp_lstchg < 0 || (spwd.sp_lstchg > 0 && spwd.sp_max < 0))
    {
        return getUnexpiringPasswordTime();
    }

    // if last change is 0, then password must be changed
    // https://linux.die.net/man/5/shadow assume its now
    if (spwd.sp_lstchg == 0)
    {
        using namespace std::chrono;
        return duration_cast<seconds>(system_clock::now().time_since_epoch())
            .count();
    }

    return daysToSeconds(static_cast<uint64_t>(spwd.sp_lstchg) + spwd.sp_max);
}

void UserMgr::setPasswordExpiration(const std::string& userName,
                                    const uint64_t value)
{
    setPasswordExpirationImpl(userName, value);

    lg2::info("User's '{USER_NAME}' password expiration updated successfully",
              "USER_NAME", userName.c_str());
}

void UserMgr::setPasswordExpirationImpl(const std::string& userName,
                                        const uint64_t value)
{
    // All user management lock has to be based on /etc/shadow
    // TODO  phosphor-user-manager#10 phosphor::user::shadow::Lock lock{};
    const bool resetPasswordExpiration = (value == getUnexpiringPasswordTime());

    struct spwd spwd{};
    getShadowData(userName, spwd);

    // process last change date according to list_fields() in
    // https://github.com/shadow-maint/shadow/blob/7a796897e52293efe9e210ab8da32b7aefe65591/src/chage.c#L266

    long int lastChangeDate = spwd.sp_lstchg;
    if (lastChangeDate <= 0 && !resetPasswordExpiration)
    {
        // if last change is 0, then password must be changed
        // https://linux.die.net/man/5/shadow make last change value valid,
        // update it to today
        // if last change is negative, then password does not expire, update it
        // to today as well
        using namespace std::chrono;
        lastChangeDate =
            duration_cast<days>(system_clock::now().time_since_epoch()).count();
    }

    long int passwordAgeDays = spwd.sp_max;
    if (resetPasswordExpiration)
    {
        // if password expiration must be reset, do it via last negative maximum
        // password age
        passwordAgeDays = getUnexpiringPasswordAge();
    }
    else
    {
        const uint64_t date = secondsToDays(value);
        const long int expirationDate =
            (date > std::numeric_limits<long int>::max())
                ? std::numeric_limits<long int>::max()
                : date;

        // if password expiration date is less than last change date, then this
        // leads to the situation when password age is negative, which in turn
        // is treated by system as password does not expire, hence treat such a
        // value of password expiration as invalid
        if (expirationDate < lastChangeDate)
        {
            lg2::error(
                "Password expiration date specified is less than password last change date for user '{USER_NAME}'",
                "USER_NAME", userName.c_str());
            elog<InvalidArgument>(
                Argument::ARGUMENT_NAME("User's password expiration date"),
                Argument::ARGUMENT_VALUE("less then last change date"));
        }

        // set password expiration via maximum password age
        passwordAgeDays = expirationDate - lastChangeDate;
    }

    try
    {
        executeUserPasswordExpiration(userName.c_str(), lastChangeDate,
                                      passwordAgeDays);
    }
    catch (const std::exception& e)
    {
        lg2::error("Unable to update user's '{USER_NAME}' password expiration",
                   "USER_NAME", userName.c_str());
        elog<InternalFailure>();
    }
}

void UserMgr::createUser2(std::string userName, UserCreateMap createProps)
{
    createUserImpl(userName, createProps);

    auto passwordExpiration = getDefaultPasswordExpiration();
    if (createProps.contains(UserProperty::PasswordExpiration))
        passwordExpiration =
            std::get<uint64_t>(createProps[UserProperty::PasswordExpiration]);

    // maximum value (default value of password expiration) means not to set
    // password expiration
    if (passwordExpiration != getDefaultPasswordExpiration())
    {
        try
        {
            setPasswordExpirationImpl(userName, passwordExpiration);
        }
        catch (const sdbusplus::exception::generated_exception& e2)
        {
            // delete user created by createUserImpl
            deleteUserImpl(userName);
            throw;
        }
        catch (const std::exception& e2)
        {
            // delete user created by createUserImpl
            deleteUserImpl(userName);
            lg2::error(
                "User's password expiration value is incorrect for user '{USER_NAME}'",
                "USER_NAME", userName.c_str());

            elog<InvalidArgument>(
                Argument::ARGUMENT_NAME("Password Expiration"),
                Argument::ARGUMENT_VALUE(
                    std::to_string(passwordExpiration).c_str()));
        }
    }

    lg2::info("User '{USERNAME}' created successfully", "USERNAME", userName);
}

void getPamOrderInfo(const std::string confFile,
                     std::vector<uint8_t>& currentPamOrder,
                     std::vector<std::string>& preDefinePamOrder)
{
    std::ifstream file(confFile);
    std::string lineBuf;

    if (!file.is_open())
    {
        std::cerr << "Failed to open file" << confFile << std::endl;
        return;
    }

    while (std::getline(file, lineBuf))
    {
        for (int loop = 0; loop < maxPamReorderModule; loop++)
        {
            if (strstr(lineBuf.c_str(),
                       pamReorderStruct[loop].pamModuleName.c_str()) != nullptr)
            {
                currentPamOrder.push_back(pamReorderStruct[loop].pamSequenceNo);
                preDefinePamOrder[pamReorderStruct[loop].pamSequenceNo - 1] =
                    lineBuf;
            }
        }
    }
    file.close();
    return;
}

std::vector<uint8_t> UserMgr::getPamOrder()
{
    std::vector<uint8_t> currentPamOrder;
    std::vector<std::string> preDefinePamOrder(maxPamReorderModule);

    getPamOrderInfo(pamCommonAuthConf, currentPamOrder, preDefinePamOrder);

    return currentPamOrder;
}

std::map<uint8_t, std::string> UserMgr::getChannelInterfaceMap()
{
    constexpr auto ChannelConfigPath =
        "/usr/share/ipmi-providers/channel_config.json";
    std::map<uint8_t, std::string> availableChannelsMap;
    auto dataOpt = readJsonFile(ChannelConfigPath);

    if (!dataOpt)
    {
        return availableChannelsMap;
    }

    const auto& data = *dataOpt;
    if (data.empty())
    {
        lg2::error("Channel config is empty");
        return availableChannelsMap;
    }

    for (const auto& [key, value] : data.items())
    {
        if (!value.contains("channel_info"))
        {
            continue;
        }

        const auto& chInfo = value["channel_info"];
        if (chInfo.contains("medium_type") &&
            chInfo["medium_type"] == "lan-802.3")
        {
            try
            {
                availableChannelsMap[static_cast<uint8_t>(std::stoi(key))] =
                    value.value("name", "Unknown");
            }
            catch (const std::exception& e)
            {
                lg2::error("Invalid channel key: {KEY} - {ERROR}", "KEY", key,
                           "ERROR", e.what());
            }
        }
    }
    return availableChannelsMap;
}

std::string modifyPamOrderLineBuf(std::string pamOrderLineBuf, uint8_t value)
{
    size_t successPos = pamOrderLineBuf.find("success=");

    if (successPos != std::string::npos)
    {
        size_t numStart = successPos + 8;
        size_t numEnd = pamOrderLineBuf.find_first_of(" ]", numStart);

        if (numEnd != std::string::npos)
        {
            pamOrderLineBuf.replace(numStart, numEnd - numStart,
                                    std::to_string(value));
        }
    }

    return pamOrderLineBuf;
}

bool updatePamOrder(const std::string confFile,
                    std::vector<uint8_t> reqPamOrder)
{
    std::vector<std::string> preDefinePamOrder(maxPamReorderModule);
    std::string lineBuf;
    bool isModified = false;
    bool notFound = false;
    std::string confFileTmp = confFile + "tmp";
    std::vector<uint8_t> currentPamOrder;

    getPamOrderInfo(confFile, currentPamOrder, preDefinePamOrder);

    if (reqPamOrder == currentPamOrder)
    {
        std::cerr << "Requested pamOrder is the same as the previous"
                  << std::endl;
        return false;
    }

    std::ifstream file(confFile);
    if (!file.is_open())
    {
        std::cerr << "Failed to open file" << confFile << std::endl;
        return false;
    }
    std::ofstream outFile(confFileTmp);
    if (!outFile.is_open())
    {
        std::cerr << "Failed to open file" << confFileTmp << std::endl;
        file.close();
        return false;
    }

    while (std::getline(file, lineBuf))
    {
        for (int loop = 0; loop < maxPamReorderModule; loop++)
        {
            if (strstr(lineBuf.c_str(),
                       pamReorderStruct[loop].pamModuleName.c_str()) != nullptr)
            {
                notFound = false;
                if (!isModified)
                {
                    for (int innerLoop = 0; innerLoop < maxPamReorderModule;
                         innerLoop++)
                    {
                        std::string pamOrderBuf = modifyPamOrderLineBuf(
                            preDefinePamOrder[reqPamOrder[innerLoop] - 1],
                            maxPamReorderModule + 1 - innerLoop);
                        outFile << pamOrderBuf << std::endl;
                    }
                    isModified = true;
                }
                break;
            }
            else
            {
                notFound = true;
            }
        }

        if (notFound)
        {
            outFile << lineBuf << std::endl;
        }
    }

    file.close();
    outFile.close();

    boost::interprocess::file_lock f_lock(confFile.c_str());

    f_lock.lock();

    if (std::rename(confFileTmp.c_str(), confFile.c_str()) != 0)
    {
        std::cerr << "Error renaming temporary config file.\n";
        return false;
    }

    f_lock.unlock();

    return true;
}

bool UserMgr::setPamOrder(std::vector<uint8_t> reqPamOrder)
{
    std::unordered_set<uint8_t> nonDublicateElement;

    if (reqPamOrder.size() != maxPamReorderModule)
    {
        lg2::error("Invalid Pam Order");
        elog<InvalidArgument>(Argument::ARGUMENT_NAME("reqPamOrder"),
                              Argument::ARGUMENT_VALUE("NULL"));
    }

    for (const auto& element : reqPamOrder)
    {
        if ((element < 1) || (element > maxPamReorderModule))
        {
            lg2::error("Invalid Pam Order");
            elog<InvalidArgument>(Argument::ARGUMENT_NAME("reqPamOrder"),
                                  Argument::ARGUMENT_VALUE("NULL"));
        }
        if (nonDublicateElement.find(element) != nonDublicateElement.end())
        {
            lg2::error("Invalid Pam Order");
            elog<InvalidArgument>(Argument::ARGUMENT_NAME("reqPamOrder"),
                                  Argument::ARGUMENT_VALUE("NULL"));
        }
        nonDublicateElement.insert(element);
    }

    if (!updatePamOrder(pamCommonAuthConf, reqPamOrder))
    {
        std::cerr << "Fail to update pam order" << pamCommonAuthConf
                  << std::endl;
        return false;
    }
    if (!updatePamOrder(pamCommonAccountConf, reqPamOrder))
    {
        std::cerr << "Fail to update pam order" << pamCommonAccountConf
                  << std::endl;
        return false;
    }

    return true;
}

} // namespace user
} // namespace phosphor
