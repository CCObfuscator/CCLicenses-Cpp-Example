// LicensedApp.exe --hash   prints the hash to approve in console > App settings > Program hash

#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>

#include "cclicenses.hpp"
#include "config.hpp"
#include "hardware.hpp"
#include "program_file.hpp"

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "--hash") {
        std::cout << program_file::hash() << "\n";
        return 0;
    }

    const char* key_file = "license.key";
    std::string key;
    std::ifstream(key_file) >> key;
    if (key.empty()) {
        std::cout << "License key: " << std::flush;
        std::getline(std::cin, key);
        while (!key.empty() && std::isspace(static_cast<unsigned char>(key.back()))) key.pop_back();
    }

    try {
        cclicenses::Client client(config::api_url, config::app_name, config::owner_id, config::public_key, config::tls_pins);
        cclicenses::Guard guard(client, key, hardware::id(config::app_name), config::version, program_file::hash(), [](const std::string& reason) {
            std::cerr << "License stopped: " << reason << std::endl;
            std::_Exit(1); // in a real program: save the user's work first
        });
        guard.start(config::check_every);

        std::ofstream(key_file) << key; // remember it only after it worked
        const std::time_t expires = guard.expires_at();
        std::tm local{};
        localtime_s(&local, &expires);
        std::cout << "License active until " << std::put_time(&local, "%Y-%m-%d %H:%M") << std::endl;

        // ---- Your program starts here ----
        // Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
        //   const auto settings = client.variable("settings");
        std::cout << "Running. Press Enter to exit." << std::endl;
        std::cin.get();

        guard.stop();
        client.logout();
        return 0;
    } catch (const cclicenses::LicenseError& error) {
        std::cerr << "Access denied: " << error.what() << "\n";
    } catch (const cclicenses::UntrustedServerError& error) {
        std::cerr << "The license server cannot be trusted: " << error.what() << "\n";
    } catch (const cclicenses::NetworkError& error) {
        std::cerr << "Could not reach the license server: " << error.what() << "\n";
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
    }
    return 1;
}
