# Copyright 2019 CyberArk, LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from html.parser import HTMLParser

class SamlHtmlParser(HTMLParser):
    '''
    Parser for HTML response received from handleAppClick method
    '''
    def __init__(self):
        super().__init__()
        self.reset()
        self.saml = ''
        self._fallback = ''

    def handle_starttag(self, tag, attrs):
        # The SAMLResponse field, whether or not the tag is closed with "/>".
        if tag == 'input':
            values = dict(attrs)
            if (values.get('name') or '').lower() == 'samlresponse' and values.get('value'):
                self.saml = values['value']

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        # Fallback for a page without that field name: any other "/>" input except TARGET.
        if (tag == 'input'):
            for attr in attrs:
                if (attr[0] == 'name' and attr[1] == 'TARGET'):
                    break
                if (attr[0] == 'value'):
                    self._fallback = attr[1]

    def get_saml(self):
        return self.saml or self._fallback or ''

    def clean(self):
        self.saml = ''
        self._fallback = ''


class AppErrorHtmlParser(HTMLParser):
    '''
    Parser for the "Unable to Launch Application" error page that CyberArk Identity returns from
    handleAppClick when the app cannot be launched (no permission, policy block, app removed, ...).
    Collects the text of the elements with class error-title, error-text and error-details.
    '''
    _FIELDS = {'error-title': 'title', 'error-text': 'text', 'error-details': 'details'}

    def __init__(self):
        super().__init__()
        self.fields = {}
        self._current = None
        self._tag = None
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        if self._current is not None:
            if tag == self._tag:
                self._depth += 1
            return
        for css_class in (dict(attrs).get('class') or '').split():
            if css_class in self._FIELDS:
                self._current = self._FIELDS[css_class]
                self._tag = tag
                self._depth = 1
                return

    def handle_endtag(self, tag):
        if self._current is not None and tag == self._tag:
            self._depth -= 1
            if self._depth == 0:
                self._current = None
                self._tag = None

    def handle_data(self, data):
        if self._current is not None:
            self.fields[self._current] = self.fields.get(self._current, '') + data

    def get_error(self):
        # Collapse whitespace and use plain quotes so the text prints safely in any console code page.
        quotes = {'‘': "'", '’': "'", '“': '"', '”': '"'}
        cleaned = {}
        for key, value in self.fields.items():
            if value.strip():
                text = ' '.join(value.split())
                for fancy, plain in quotes.items():
                    text = text.replace(fancy, plain)
                cleaned[key] = text
        return cleaned