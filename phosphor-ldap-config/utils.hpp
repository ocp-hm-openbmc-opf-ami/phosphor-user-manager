#pragma once

#include <string>
#include <cstdint>

namespace phosphor
{
namespace ldap
{

/** @brief checks that the given URI is valid LDAP's URI.
 *      LDAP's URL begins with "ldap://" and LDAPS's URL begins with "ldap://"
 *  @param[in] URI - URI which needs to be validated.
 *  @param[in] scheme - LDAP's scheme, scheme equals to "ldaps" to validate
 *       against LDAPS type URI, for LDAP type URI it is equals to "ldap".
 *  @returns true if it is valid otherwise false.
 */
bool isValidLDAPURI(const std::string& uri, const char* scheme);

/**
 * @brief Checks if the given IP address is IPv6.
 * 
 * @param ip The IP address to check.
 * @return true if the IP address is IPv6, false otherwise.
 */
bool isIPv6(const std::string& ip);

/**
 * @brief Extracts the IP address from a given URI.
 * 
 * @param url The URI from which to extract the IP address.
 * @return The extracted IP address as a string.
 */
std::string getIPAddressFromURI(const std::string& url);

/**
 * @brief Constructs an LDAP URL from the given scheme and IP address.
 * 
 * @param scheme The scheme to use (e.g., "ldap").
 * @param ip The IP address to include in the URL.
 * @return The constructed LDAP URL as a string.
 */
std::string constructLDAPURL(const std::string& scheme, const std::string& ip);

/**
 * @brief Extracts the scheme from a given URI.
 * 
 * @param url The URI from which to extract the scheme.
 * @return The extracted scheme as a string.
 */
std::string getSchemeFromURI(const std::string& url);

} // namespace ldap
} // namespace phosphor
