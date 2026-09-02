#include "config.h"

#include "user_mgr.hpp"

#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/log.hpp>

using namespace phosphor::logging;
using InternalFailure =
    sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;

// D-Bus root for user manager
constexpr auto userManagerRoot = "/xyz/openbmc_project/user";

int main(int /*argc*/, char** /*argv*/)
{
    try
    {
        /* Create a new default sdbusplus bus object */
        sdbusplus::bus::bus bus = sdbusplus::bus::new_default();

        /* Create an I/O context for Boost.Asio */
        boost::asio::io_context io;

        /* Create an asynchronous D-Bus connection shared pointer */
        auto asyncBus = std::make_shared<sdbusplus::asio::connection>(io);

        /* Create a sdbusplus server object manager */
        sdbusplus::server::manager_t objManager(bus, userManagerRoot);

        phosphor::user::UserMgr userMgr(asyncBus.get(), bus, userManagerRoot);

        // Claim the bus now
        bus.request_name(USER_MANAGER_BUSNAME);

        // Setup the timer
        phosphor::user::setupTimer(io);

        /* Run the Boost.Asio I/O event loop */
        io.run();
    }
    catch (const InternalFailure& e)
    {
        lg2::error("Internal Failure in User Manager service: {ERROR}", "ERROR",
                   e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const sdbusplus::exception::SdBusError& e)
    {
        lg2::error("Failed to initialize User Manager service: {ERROR}",
                   "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const boost::system::system_error& e)
    {
        lg2::error("Boost System Error: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const boost::asio::invalid_service_owner& e)
    {
        lg2::error("Invalid Service Owner: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const boost::asio::execution::bad_executor& e)
    {
        lg2::error("Bad Executor Error: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const std::invalid_argument& e)
    {
        lg2::error("Invalid Argument: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const std::runtime_error& e)
    {
        lg2::error("Runtime Error: {ERROR}", "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (const std::exception& e)
    {
        lg2::error("Failed to initialize User Manager service: {ERROR}",
                   "ERROR", e.what());
        elog<InternalFailure>();
        return -1;
    }
    catch (...)
    {
        lg2::error("Unhandled unknown exception in main()");
        elog<InternalFailure>();
        return -1;
    }
}
