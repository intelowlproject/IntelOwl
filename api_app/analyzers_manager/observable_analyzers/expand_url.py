import logging
import re

import requests
from bs4 import BeautifulSoup

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerRunException

logger = logging.getLogger(__name__)

MAX_REDIRECTS = 10
REQUEST_TIMEOUT = (5, 15)


class ExpandURL(ObservableAnalyzer):
    def find_redirection_url(self, response: requests.Response) -> str | None:
        logger.info(f"Finding redirect URL in {response.url}")
        try:
            soup = BeautifulSoup(response.text, features="html.parser")
            refresh_meta_tag = soup.find("meta", attrs={"http-equiv": "refresh"})
            if refresh_meta_tag is None:
                logger.info(f"No redirect URL found for {response.url}, returning None")
                return None

            content = refresh_meta_tag.get("content")
            if not content:
                return None

            match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", content, flags=re.IGNORECASE)
            if not match:
                return None

            redirect_url = match.group(1).strip()
            if not redirect_url:
                return None

            logger.info(f"Found redirect URL: {redirect_url}")
            return redirect_url

        except Exception as e:
            raise AnalyzerRunException(f"Unable to find redirection URL: {e}")

    def expand_url(self, url) -> list[str]:
        headers = {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/138.0.0.0 Safari/537.36"
        }
        redirection_chain = []
        visited_urls = {url}
        hops = 0
        current_url = url

        logger.info(f"Expanding {url}")
        try:
            while hops < MAX_REDIRECTS:
                final_response = requests.get(
                    current_url,
                    headers=headers,
                    allow_redirects=True,
                    timeout=REQUEST_TIMEOUT,
                )
                final_response.raise_for_status()

                for response in final_response.history:
                    redirection_chain.append(response.url)
                    hops += 1
                    if hops >= MAX_REDIRECTS:
                        raise AnalyzerRunException(
                            f"Exceeded maximum redirect hops ({MAX_REDIRECTS}) for {self.observable_name}"
                        )

                if not final_response.is_redirect:
                    redirection_chain.append(final_response.url)
                    redirect_url = self.find_redirection_url(final_response)
                    if not redirect_url:
                        break

                    if redirect_url in visited_urls:
                        raise AnalyzerRunException(
                            f"Redirect loop detected for {self.observable_name}: {redirect_url}"
                        )

                    hops += 1
                    if hops > MAX_REDIRECTS:
                        raise AnalyzerRunException(
                            f"Exceeded maximum redirect hops ({MAX_REDIRECTS}) for {self.observable_name}"
                        )

                    visited_urls.add(redirect_url)
                    redirection_chain.append(redirect_url)
                    current_url = redirect_url

            if len(redirection_chain) > 1 and redirection_chain[-1] == redirection_chain[-2]:
                redirection_chain.pop()

        except AnalyzerRunException:
            raise
        except requests.HTTPError as e:
            raise AnalyzerRunException(f"Unable to make a request : {e}")
        except Exception as e:
            raise AnalyzerRunException(f"Unable to expand URL for {self.observable_name}: {e}")

        logger.info("Expanding URL complete, returning with redirection chain")
        return redirection_chain

    @classmethod
    def update(cls):
        pass

    def run(self):
        redirection_chain = self.expand_url(self.observable_name)
        if not redirection_chain:
            raise AnalyzerRunException(f"No redirection chain found for {self.observable_name}")
        return {
            "actual_url": redirection_chain[-1],
            "fake_url": redirection_chain[0],
            "redirection_chain": redirection_chain,
        }
