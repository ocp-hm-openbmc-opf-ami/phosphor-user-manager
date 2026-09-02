/* ****************************************************************
 *
 * Filename : kerberos_config.hpp
 *
 * @brief Implementation of kerberos config Manager
 *
 * Author: Krishna Raj krishnar@ami.com
 *
 *****************************************************************/

#include <string.h>

#include <sdbusplus/asio/object_server.hpp>

#include <iostream>
#include <map>

static constexpr const char* kerberosMgrObj =
    "/xyz/openbmc_project/kerberos/config";
static constexpr const char* kerberosDbusNmae =
    "xyz.openbmc_project.Kerberos.Config";
static constexpr const char* interface = "xyz.openbmc_project.Kerberos.Config";
