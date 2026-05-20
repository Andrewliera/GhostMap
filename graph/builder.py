from urllib.parse import urlparse


class GraphBuilder:
    def build(self, pages, findings, network):
        graph = {}

        # create nodes
        for page in pages:
            graph[page["url"]] = {
                "links": page["links"],
                "apis": page["apis"],
                "network": [],
                "risks": [],
            }

        # 🔥 attach network calls (FIXED INDENTATION)
        for call in network:
            if call.get("type") != "request":
                continue

            url = call.get("url", "")

            for page_url in graph:
                if self.same_domain(page_url, url):
                    graph[page_url]["network"].append(call)

        # 🔥 attach risks (you can improve this later)
        for f in findings:
            url = f.get("url", "")

            for page_url in graph:
                if self.same_domain(page_url, url):
                    graph[page_url]["risks"].append(f)

        return graph

    def same_domain(self, page_url, target_url):
        def normalize(netlock):
            return netlock.replace("www.", "")

        return normalize(urlparse(page_url).netloc) == normalize(
            urlparse(target_url).netloc
        )
